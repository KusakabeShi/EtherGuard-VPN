/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

// Package conn opens the uplinks of a node and resolves endpoints.
//
// An uplink is one ISP in one address family. A node sends from and listens on one socket per
// uplink. Uplinks are identified by number, never by address, because addresses may change.
package conn

import (
	"fmt"
	"net/netip"
)

// MaxISP is the highest ISP number.
const MaxISP = 127

// UplinkID is an address family and an ISP number (1 to MaxISP). It is sent in every handshake.
// Uplinks of both address families with the same number belong to the same ISP.
type UplinkID uint8

const uplinkIPv6 = 0x80

func NewUplinkID(ipv6 bool, isp uint8) UplinkID {
	if ipv6 {
		return UplinkID(isp | uplinkIPv6)
	}
	return UplinkID(isp)
}

func (id UplinkID) IsIPv6() bool { return id&uplinkIPv6 != 0 }
func (id UplinkID) ISP() uint8   { return uint8(id &^ uplinkIPv6) }

// Valid reports whether the ISP number is valid. Remote IDs come from the network.
func (id UplinkID) Valid() bool { return id.ISP() != 0 }

func (id UplinkID) String() string {
	if id.IsIPv6() {
		return fmt.Sprintf("v6/%d", id.ISP())
	}
	return fmt.Sprintf("v4/%d", id.ISP())
}

// Af returns the address family of the uplink.
func (id UplinkID) Af() EnabledAf {
	if id.IsIPv6() {
		return EnabledAf6
	}
	return EnabledAf4
}

// Uplink describes the socket of an uplink.
type Uplink struct {
	ID        UplinkID
	Bind      netip.Addr // local address, invalid for any
	Interface string     // network interface, empty for any
	FwMark    uint32
	Port      uint16 // 0: the common listen port
}

// DefaultUplinks returns ISP 1 of each enabled address family.
func DefaultUplinks(af EnabledAf, fwmark uint32) (uplinks []Uplink) {
	add := func(ipv6 bool, listen string) {
		u := Uplink{ID: NewUplinkID(ipv6, 1), FwMark: fwmark}
		if addr, err := netip.ParseAddr(listen); err == nil && addr.Is4() != ipv6 && !addr.IsUnspecified() {
			u.Bind = addr
		}
		uplinks = append(uplinks, u)
	}
	if af.IPv4 {
		add(false, af.ListenIPv4)
	}
	if af.IPv6 {
		add(true, af.ListenIPv6)
	}
	return
}
