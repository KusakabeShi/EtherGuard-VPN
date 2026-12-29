/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/control"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

const (
	localAddrsInterval = 10 * time.Second
	maxLocalAddrs      = 4 // for each uplink
)

// localAddrs looks for addresses of this node from time to time. It does that in the background,
// because DNS may be slow.
type localAddrs[T any] struct {
	next      time.Time
	searching atomic.Bool
	found     atomic.Pointer[[]T]
}

// get returns what was found until now.
func (l *localAddrs[T]) get(now time.Time, search func() []T) []T {
	if !now.Before(l.next) && l.searching.CompareAndSwap(false, true) {
		l.next = now.Add(localAddrsInterval)
		go func() {
			list := search()
			l.found.Store(&list)
			l.searching.Store(false)
		}()
	}
	if list := l.found.Load(); list != nil {
		return *list
	}
	return nil
}

// localEndpoints returns the addresses of this node: the additional ones, and unless skip is set
// those of its interfaces. peers are the nodes to which it already knows the way.
func (device *Device) localEndpoints(additional []string, skip bool, peers []*Peer) (list []control.Endpoint) {
	add := func(uplink conn.UplinkID, addr netip.AddrPort) {
		e := control.Endpoint{Uplink: uplink, Addr: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), Local: true}
		if !slices.Contains(list, e) {
			list = append(list, e)
		}
	}
	for _, url := range additional {
		found := false
		for _, ipv6 := range []bool{false, true} {
			uplink := conn.NewUplinkID(ipv6, 1)
			if addr, err := resolve(url, uplink); err == nil {
				add(uplink, addr)
				found = true
			}
		}
		if !found {
			device.log.Errorf("AdditionalLocalIP: can't resolve %v", url)
		}
	}
	if skip {
		return
	}

	uplinks := device.bind.Uplinks()
	inside := interfaceAddrs(func(name string, _ []netip.Addr) bool { return name == device.EdgeConfig.Interface.Name })
	usable := func(addr netip.Addr) bool {
		return !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !slices.Contains(inside, addr)
	}
	addrs := make(map[conn.UplinkID][]netip.Addr)
	var all []netip.Addr
	for _, uplink := range uplinks {
		found := device.bind.FixedAddrs(uplink)
		if found == nil {
			found = usedAddrs(uplink, peers)
			// With several uplinks, it isn't known which of them the system would use.
			if !slices.ContainsFunc(uplinks, func(u conn.UplinkID) bool { return u != uplink && u.IsIPv6() == uplink.IsIPv6() }) {
				if addr, ok := defaultAddr(uplink.IsIPv6()); ok && !slices.Contains(found, addr) {
					found = append(found, addr)
				}
			}
			found = slices.DeleteFunc(found, func(a netip.Addr) bool { return !usable(a) })
		}
		addrs[uplink] = found
		all = append(all, found...)
	}
	for _, uplink := range uplinks {
		port := device.bind.UplinkPort(uplink)
		if port == 0 {
			continue
		}
		found := addrs[uplink]
		if len(found) == 0 && device.bind.FixedAddrs(uplink) == nil {
			// There may be a network without a way to the internet.
			found = interfaceAddrs(func(_ string, list []netip.Addr) bool {
				return slices.ContainsFunc(list, func(a netip.Addr) bool { return slices.Contains(all, a) })
			})
			found = slices.DeleteFunc(found, func(a netip.Addr) bool { return a.Is6() != uplink.IsIPv6() || !usable(a) })
		}
		for _, addr := range found[:min(len(found), maxLocalAddrs)] {
			if !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
				add(uplink, netip.AddrPortFrom(addr, port))
			}
		}
	}
	return
}

// usedAddrs returns the local addresses that the system chooses for connections with these peers.
func usedAddrs(uplink conn.UplinkID, peers []*Peer) (addrs []netip.Addr) {
	for _, peer := range peers {
		for _, link := range peer.getLinks() {
			if link.Local != uplink || (peer.ID != mtypes.NodeID_SuperNode && !link.usable()) {
				continue
			}
			if addr, ok := sourceAddr(link.dst()); ok && !slices.Contains(addrs, addr) {
				addrs = append(addrs, addr)
			}
		}
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return
}

// defaultAddr returns the local address that the system chooses for the internet.
func defaultAddr(ipv6 bool) (netip.Addr, bool) {
	if ipv6 {
		return sourceAddr("[2001:4860:4860::8888]:53")
	}
	return sourceAddr("8.8.8.8:53")
}

// sourceAddr asks the system which local address it uses for dst. This doesn't send anything.
func sourceAddr(dst string) (addr netip.Addr, ok bool) {
	if dst == "" {
		return
	}
	c, err := net.Dial("udp", dst)
	if err != nil {
		return
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone(""), true
}

// interfaceAddrs returns the addresses of the chosen interfaces.
func interfaceAddrs(choose func(name string, addrs []netip.Addr) bool) (addrs []netip.Addr) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, i := range interfaces {
		list, err := i.Addrs()
		if err != nil {
			continue
		}
		var own []netip.Addr
		for _, a := range list {
			if n, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(n.IP); ok {
					own = append(own, addr.Unmap())
				}
			}
		}
		if choose(i.Name, own) {
			addrs = append(addrs, own...)
		}
	}
	return
}
