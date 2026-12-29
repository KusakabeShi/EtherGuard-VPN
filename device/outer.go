/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// If the VPN is part of a bridge, nodes may reach the local addresses of each other through the VPN.
// A link like that needs the route it replaces, so it would be a loop. That's why the VPN doesn't
// carry packets of the links between its own nodes.

// outerAddrs are the addresses which are used by the links of this node, other edges, and supernodes.
type outerAddrs struct{ own, edges, supernodes map[netip.AddrPort]bool }

func (m *mesh) updateOuterAddrs(now time.Time) {
	outer := &outerAddrs{make(map[netip.AddrPort]bool), make(map[netip.AddrPort]bool), make(map[netip.AddrPort]bool)}
	for _, addr := range m.host.get(now, func() []netip.Addr {
		return interfaceAddrs(func(string, []netip.Addr) bool { return true })
	}) {
		for _, uplink := range m.device.bind.Uplinks() {
			outer.own[netip.AddrPortFrom(addr, m.device.bind.UplinkPort(uplink))] = true
		}
	}
	for _, f := range m.found {
		for _, a := range f.uplinks {
			for _, addr := range a.addrs {
				outer.edges[addr] = true
			}
		}
	}
	add := func(peers []*Peer, to map[netip.AddrPort]bool) {
		for _, peer := range peers {
			for _, link := range peer.getLinks() {
				if addr, err := netip.ParseAddrPort(link.dst()); err == nil {
					to[addr] = true
				}
			}
		}
	}
	add(m.device.edgePeers(), outer.edges)
	add(m.device.superPeers(), outer.supernodes)
	m.device.outerAddrs.Store(outer)
}

// isOuter returns whether an Ethernet frame is a packet from one edge of this VPN to another one.
func (device *Device) isOuter(frame []byte) bool {
	outer := device.outerAddrs.Load()
	if outer == nil {
		return false
	}
	src, dst, ok := udpAddrs(frame)
	if !ok {
		return false
	}
	if outer.own[src] {
		return !outer.supernodes[dst] // an edge may have changed its address
	}
	return outer.edges[src] && outer.edges[dst]
}

// udpAddrs returns the addresses of a UDP packet in an Ethernet frame.
func udpAddrs(frame []byte) (src, dst netip.AddrPort, ok bool) {
	const udp = 17
	if len(frame) < 18 {
		return
	}
	etherType, packet := binary.BigEndian.Uint16(frame[12:]), frame[14:]
	if etherType == 0x8100 { // VLAN
		etherType, packet = binary.BigEndian.Uint16(frame[16:]), frame[18:]
	}
	var from, to netip.Addr
	switch {
	case etherType == 0x0800 && len(packet) >= 20 && packet[9] == udp:
		if binary.BigEndian.Uint16(packet[6:])&0x1fff != 0 {
			return // not the first fragment
		}
		from, to = netip.AddrFrom4([4]byte(packet[12:])), netip.AddrFrom4([4]byte(packet[16:]))
		packet = packet[min(int(packet[0]&15)*4, len(packet)):]
	case etherType == 0x86dd && len(packet) >= 40 && packet[6] == udp:
		from, to = netip.AddrFrom16([16]byte(packet[8:])), netip.AddrFrom16([16]byte(packet[24:]))
		packet = packet[40:]
	default:
		return
	}
	if len(packet) < 4 {
		return
	}
	return netip.AddrPortFrom(from, binary.BigEndian.Uint16(packet)), netip.AddrPortFrom(to, binary.BigEndian.Uint16(packet[2:])), true
}
