/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/linkstate"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

func udpFrame(src, dst string, vlan bool) []byte {
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	f := make([]byte, 12)
	if vlan {
		f = append(f, 0x81, 0, 0, 5)
	}
	if s.Addr().Is4() {
		h := make([]byte, 24) // with 4 bytes of options
		h[0], h[9] = 0x46, 17
		copy(h[12:], s.Addr().AsSlice())
		copy(h[16:], d.Addr().AsSlice())
		f = append(append(f, 0x08, 0), h...)
	} else {
		h := make([]byte, 40)
		h[0], h[6] = 0x60, 17
		copy(h[8:], s.Addr().AsSlice())
		copy(h[24:], d.Addr().AsSlice())
		f = append(append(f, 0x86, 0xdd), h...)
	}
	f = binary.BigEndian.AppendUint16(f, s.Port())
	f = binary.BigEndian.AppendUint16(f, d.Port())
	return append(f, 0, 12, 0, 0, 1, 2, 3, 4)
}

// The VPN must not carry the packets of its own links.
func TestOuterPackets(t *testing.T) {
	set := func(list ...string) map[netip.AddrPort]bool {
		m := make(map[netip.AddrPort]bool)
		for _, a := range list {
			m[netip.MustParseAddrPort(a)] = true
		}
		return m
	}
	d := new(Device)
	if d.isOuter(udpFrame("10.0.0.1:3001", "10.0.0.2:3001", false)) {
		t.Error("static mode")
	}
	d.outerAddrs.Store(&outerAddrs{
		own:        set("10.0.0.1:3001", "[fd00::1]:3001"),
		edges:      set("10.0.0.2:3001", "10.0.0.3:3001", "[fd00::2]:3001"),
		supernodes: set("10.0.0.9:3456"),
	})
	for _, c := range []struct {
		src, dst string
		outer    bool
	}{
		{"10.0.0.1:3001", "10.0.0.2:3001", true},
		{"[fd00::1]:3001", "[fd00::2]:3001", true},
		{"10.0.0.1:3001", "10.0.0.7:3001", true},  // the edge has a new address
		{"10.0.0.3:3001", "10.0.0.2:3001", true},  // another edge in the same LAN
		{"10.0.0.1:3001", "10.0.0.9:3456", false}, // supernode
		{"10.0.0.3:3001", "10.0.0.9:3456", false},
		{"10.0.0.1:3002", "10.0.0.2:3001", false}, // other programs
		{"10.0.0.5:3001", "10.0.0.2:3001", false}, // another VPN
		{"10.0.0.2:3001", "10.0.0.5:53", false},
	} {
		for _, vlan := range []bool{false, true} {
			f := udpFrame(c.src, c.dst, vlan)
			if got := d.isOuter(f); got != c.outer {
				t.Errorf("%v to %v, VLAN %v: %v", c.src, c.dst, vlan, got)
			}
			for n := range f { // incomplete frames
				d.isOuter(f[:n])
			}
		}
	}
	fragment := udpFrame("10.0.0.1:3001", "10.0.0.2:3001", false)
	fragment[14+7] = 1
	if d.isOuter(fragment) {
		t.Error("a fragment has no ports")
	}
	tcp := udpFrame("10.0.0.1:3001", "10.0.0.2:3001", false)
	tcp[14+9] = 6
	if d.isOuter(tcp) {
		t.Error("TCP")
	}
}

// Addresses which others see are first, because only those work through a NAT, unless it is the same NAT.
func TestEndpointOrder(t *testing.T) {
	v4, v6 := conn.NewUplinkID(false, 1), conn.NewUplinkID(true, 1)
	at := netip.MustParseAddrPort
	public, public2, local, ipv6 := at("192.0.2.1:3001"), at("192.0.2.1:4001"), at("10.0.0.5:3001"), at("[2001:db8::1]:3001")
	m := &mesh{device: &Device{EdgeConfig: new(mtypes.EdgeConfig)}, external: map[netip.Addr]bool{netip.MustParseAddr("198.51.100.1"): true}}
	k := linkstate.KnownPeer{
		Peer:  linkstate.Peer{ID: 2, Endpoints: []linkstate.Endpoint{{Uplink: v4, Addr: public2}, {Uplink: v4, Addr: public}, {Uplink: v4, Addr: public}}},
		Local: []linkstate.Endpoint{{Uplink: v4, Addr: local}, {Uplink: v4, Addr: public}, {Uplink: v6, Addr: ipv6}},
	}
	check := func(what string, want endpoints) {
		t.Helper()
		if got := m.endpoints(k); !reflect.DeepEqual(got, want) {
			t.Errorf("%v: %v instead of %v", what, got, want)
		}
	}
	check("other network", endpoints{v4: {public, public2, local}, v6: {ipv6}})
	m.external[public.Addr()] = true
	check("same NAT", endpoints{v4: {local, public, public2}, v6: {ipv6}})
	m.device.EdgeConfig.DynamicRoute.P2P.SkipLocalIP = true
	check("SkipLocalIP", endpoints{v4: {public, public2}})
}

func TestLocalEndpoints(t *testing.T) {
	n := newTestNode(t, 1, loopbackUplinks(1), nil)
	v4 := conn.NewUplinkID(false, 1)
	for _, skip := range []bool{false, true} {
		list := n.localEndpoints([]string{"192.0.2.1:3001"}, skip, nil)
		if len(list) == 0 || list[0].Uplink != v4 || list[0].Addr != netip.MustParseAddrPort("192.0.2.1:3001") || (skip && len(list) != 1) {
			t.Errorf("skip %v: %v", skip, list)
		}
		for _, e := range list {
			if e.Addr.Addr().IsLoopback() || e.Addr.Addr().IsLinkLocalUnicast() || e.Addr.Port() == 0 || !e.Local {
				t.Errorf("useless address %v", e)
			}
		}
	}
	all := interfaceAddrs(func(string, []netip.Addr) bool { return true })
	if !slices.Contains(all, netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("addresses of the computer: %v", all)
	}
	if addr, ok := sourceAddr("127.0.0.1:9"); !ok || !addr.IsLoopback() {
		t.Errorf("way to 127.0.0.1: %v %v", addr, ok)
	}
}
