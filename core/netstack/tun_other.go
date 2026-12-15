//go:build !linux && !android

package netstack

import (
	"errors"
	"io"
)

// OpenTunFd is only supported on Linux and Android. Desktop tests inject packets directly via Stack.Endpoint().
func OpenTunFd(fd int) (io.ReadWriteCloser, error) {
	return nil, errors.New("raw TUN fd is only supported on Linux/Android")
}
