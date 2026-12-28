/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package conn

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"syscall"
)

// This file is an EtherGuard addition. It lets a StdNetBind serve a single uplink:
// one address family, bound to one local address and/or interface.

// UplinkOptions describes the only socket a StdNetBind opens.
type UplinkOptions struct {
	ID      uint8      // reported by the endpoints of received packets
	Network string     // "udp4" or "udp6"
	Addr    netip.Addr // local address, the zero Addr listens on all addresses
	Control func(network, address string, c syscall.RawConn) error
}

// NewUplinkBind returns a StdNetBind that only opens the socket described by o.
func NewUplinkBind(o UplinkOptions) *StdNetBind {
	bind := NewStdNetBind().(*StdNetBind)
	bind.uplink = &o
	return bind
}

// NewUplinkEndpoint returns an endpoint reached through the uplink with this ID.
func NewUplinkEndpoint(uplink uint8, dst netip.AddrPort) *StdNetEndpoint {
	return &StdNetEndpoint{AddrPort: dst, uplink: uplink}
}

// Uplink returns the ID of the uplink this endpoint is reached through.
func (e *StdNetEndpoint) Uplink() uint8 { return e.uplink }

// HasSrc reports whether a source address is cached for this endpoint.
func (e *StdNetEndpoint) HasSrc() bool { return len(e.src) > 0 }

func (s *StdNetBind) uplinkID() uint8 {
	if s.uplink == nil {
		return 0
	}
	return s.uplink.ID
}

func (s *StdNetBind) listen(network string, port int) (*net.UDPConn, int, error) {
	if s.uplink == nil {
		return listenNet(network, port)
	}
	if s.uplink.Network != network {
		return nil, port, syscall.EAFNOSUPPORT
	}
	lc := listenConfig()
	if control := s.uplink.Control; control != nil {
		common := lc.Control
		lc.Control = func(network, address string, c syscall.RawConn) error {
			if err := common(network, address, c); err != nil {
				return err
			}
			return control(network, address, c)
		}
	}
	host := ""
	if s.uplink.Addr.IsValid() {
		host = s.uplink.Addr.String()
	}
	conn, err := lc.ListenPacket(context.Background(), network, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, 0, err
	}
	return conn.(*net.UDPConn), conn.LocalAddr().(*net.UDPAddr).Port, nil
}
