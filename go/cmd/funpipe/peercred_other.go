//go:build !linux

package main

import (
	"errors"
	"net"
)

// peerUID: SO_PEERCRED is Linux-only, so on other systems -uid refuses
// every session.
func peerUID(c *net.UnixConn) (int, error) {
	return -1, errors.New("no peer credentials on this system")
}
