package netstack

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	defaultNICID       tcpip.NICID = 1
	tcpReceiveWindow               = 256 * 1024
	tcpMaxInFlight                 = 1024
	channelQueueLength             = 512
)

// Tuple identifies the 4-tuple of a connection intercepted by gVisor Netstack.
type Tuple struct {
	SrcIP   netip.Addr
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16
}

// Handler receives accepted TCP streams and UDP flows from the user-space TCP/IP stack.
type Handler interface {
	HandleTCP(conn net.Conn, tuple Tuple)
	HandleUDP(conn net.Conn, tuple Tuple)
}

// Stack wraps a gVisor user-space TCP/IP stack backed by a channel.Endpoint.
type Stack struct {
	s       *stack.Stack
	ep      *channel.Endpoint
	mtu     uint32
	handler Handler

	closeOnce sync.Once
}

// New creates and initializes a transparent IPv4+IPv6 gVisor TCP/IP stack.
func New(mtu uint32, handler Handler) (*Stack, error) {
	if mtu < 576 {
		mtu = 1500
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	// Enable TCP SACK for better performance over mobile/high-latency proxies.
	sackOpt := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt); err != nil {
		s.Close()
		return nil, fmt.Errorf("enable tcp sack: %v", err)
	}

	// Moderate TCP receive buffer auto-tuning so memory stays bounded on Android.
	rcvBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4 * 1024,
		Default: tcpReceiveWindow,
		Max:     1 * 1024 * 1024,
	}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBufOpt)

	ep := channel.New(channelQueueLength, mtu, "")
	if err := s.CreateNIC(defaultNICID, ep); err != nil {
		s.Close()
		return nil, fmt.Errorf("create NIC: %v", err)
	}

	// Transparent VPN mode: accept packets for any destination IP and allow spoofing source IPs.
	if err := s.SetPromiscuousMode(defaultNICID, true); err != nil {
		s.Close()
		return nil, fmt.Errorf("set promiscuous: %v", err)
	}
	if err := s.SetSpoofing(defaultNICID, true); err != nil {
		s.Close()
		return nil, fmt.Errorf("set spoofing: %v", err)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNICID},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNICID},
	})

	ns := &Stack{
		s:       s,
		ep:      ep,
		mtu:     mtu,
		handler: handler,
	}

	tcpFwd := tcp.NewForwarder(s, tcpReceiveWindow, tcpMaxInFlight, ns.onTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, ns.onUDPForward)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return ns, nil
}

func (ns *Stack) onTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true) // send RST
		return
	}
	r.Complete(false)

	ep.SocketOptions().SetKeepAlive(true)
	conn := gonet.NewTCPConn(&wq, ep)
	tuple := Tuple{
		SrcIP:   id.Remote.Addr().Unmap(),
		SrcPort: id.Remote.Port(),
		DstIP:   id.Local.Addr().Unmap(),
		DstPort: id.Local.Port(),
	}
	go ns.handler.HandleTCP(conn, tuple)
}

func (ns *Stack) onUDPForward(r *udp.ForwarderRequest) bool {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	conn := gonet.NewUDPConn(&wq, ep)
	tuple := Tuple{
		SrcIP:   id.Remote.Addr().Unmap(),
		SrcPort: id.Remote.Port(),
		DstIP:   id.Local.Addr().Unmap(),
		DstPort: id.Local.Port(),
	}
	go ns.handler.HandleUDP(conn, tuple)
	return true
}

// Endpoint returns the underlying channel.Endpoint (useful for in-memory tests).
func (ns *Stack) Endpoint() *channel.Endpoint { return ns.ep }

// Stack returns the underlying gVisor stack (useful for in-memory test clients).
func (ns *Stack) RawStack() *stack.Stack { return ns.s }

// InjectPacket feeds a single raw IPv4/IPv6 packet into the Netstack.
func (ns *Stack) InjectPacket(raw []byte) {
	if len(raw) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch raw[0] >> 4 {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	ns.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
}

// Pump connects a TUN io.ReadWriteCloser to the Netstack until ctx is cancelled or tun closes.
func (ns *Stack) Pump(ctx context.Context, tun io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)

	// TUN -> Netstack
	go func() {
		defer wg.Done()
		buf := make([]byte, int(ns.mtu)+128)
		for {
			n, err := tun.Read(buf)
			if n > 0 {
				ns.InjectPacket(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	// Netstack -> TUN
	go func() {
		defer wg.Done()
		outBuf := make([]byte, 0, int(ns.mtu)+128)
		for {
			pkt := ns.ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			outBuf = outBuf[:0]
			for _, slice := range pkt.AsSlices() {
				outBuf = append(outBuf, slice...)
			}
			pkt.DecRef()
			if len(outBuf) > 0 {
				if _, err := tun.Write(outBuf); err != nil {
					return
				}
			}
		}
	}()

	<-ctx.Done()
	_ = tun.Close()
	wg.Wait()
}

// Close shuts down the gVisor stack and channel endpoint cleanly.
func (ns *Stack) Close() {
	ns.closeOnce.Do(func() {
		ns.ep.Close()
		ns.s.Close()
		ns.s.Wait()
	})
}
