//go:build linux || android

package netstack

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// OpenTunFd duplicates the Android/Linux TUN file descriptor and configures it as
// non-blocking so Go's epoll netpoller can unblock Read() cleanly on Close().
func OpenTunFd(fd int) (io.ReadWriteCloser, error) {
	dupFd, err := unix.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("dup tun fd %d: %w", fd, err)
	}
	if err := unix.SetNonblock(dupFd, true); err != nil {
		_ = unix.Close(dupFd)
		return nil, fmt.Errorf("set tun nonblock: %w", err)
	}
	return os.NewFile(uintptr(dupFd), "proxitor-tun"), nil
}
