/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package mtypes

import (
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"sort"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
)

// UplinkInfo describes how this node reaches the internet through one ISP.
type UplinkInfo struct {
	Bind      string `yaml:"Bind,omitempty"`      // local address
	Interface string `yaml:"Interface,omitempty"` // for dynamic addresses
	FwMark    uint32 `yaml:"FwMark,omitempty"`    // default: FwMark of the node
	Port      uint16 `yaml:"Port,omitempty"`      // default: ListenPort of the node
}

// UplinkTable maps ISP numbers to uplinks. The other nodes refer to these numbers, not to addresses.
// The same number in V4 and V6 means the same ISP.
type UplinkTable struct {
	V4 map[uint8]UplinkInfo `yaml:"v4,omitempty"`
	V6 map[uint8]UplinkInfo `yaml:"v6,omitempty"`
}

// EndpointTable maps the ISP numbers of a peer to host:port. It is only the initial address.
type EndpointTable struct {
	V4 map[uint8]string `yaml:"v4,omitempty"`
	V6 map[uint8]string `yaml:"v6,omitempty"`
}

// IsZero makes yaml omit the table if it is empty.
func (t UplinkTable) IsZero() bool   { return len(t.V4)+len(t.V6) == 0 }
func (t EndpointTable) IsZero() bool { return len(t.V4)+len(t.V6) == 0 }

func uplinkID(ipv6 bool, isp uint8) (conn.UplinkID, error) {
	if isp == 0 || isp > conn.MaxISP {
		return 0, fmt.Errorf("ISP number %d is not between 1 and %d", isp, conn.MaxISP)
	}
	return conn.NewUplinkID(ipv6, isp), nil
}

// GetUplinks returns the uplinks of the enabled address families, sorted by ID.
// Without Uplinks in the config, there is one for each address family.
func (c *EdgeConfig) GetUplinks() ([]conn.Uplink, error) {
	return c.Uplinks.uplinks(c.DisableAf, c.FwMark, c.ListenPort)
}

// GetUplinks works like GetUplinks of an edge.
func (c *SuperConfig) GetUplinks() ([]conn.Uplink, error) {
	return c.Uplinks.uplinks(c.DisableAf, c.FwMark, c.ListenPort)
}

func (t UplinkTable) uplinks(disabled conn.EnabledAf, fwmark uint32, port int) ([]conn.Uplink, error) {
	af := disabled.Disalbed2Enabled()
	if t.IsZero() {
		return conn.DefaultUplinks(af, fwmark), nil
	}
	var uplinks []conn.Uplink
	add := func(ipv6 bool, table map[uint8]UplinkInfo) error {
		for isp, info := range table {
			id, err := uplinkID(ipv6, isp)
			if err != nil {
				return fmt.Errorf("Uplinks: %w", err)
			}
			u := conn.Uplink{ID: id, Interface: info.Interface, FwMark: info.FwMark, Port: info.Port}
			if u.FwMark == 0 {
				u.FwMark = fwmark
			}
			if u.Port == 0 {
				u.Port = uint16(port)
			}
			if info.Bind != "" {
				u.Bind, err = netip.ParseAddr(info.Bind)
				if err != nil {
					return fmt.Errorf("uplink %v: %w", id, err)
				}
				if u.Bind.IsUnspecified() {
					u.Bind = netip.Addr{}
				} else if u.Bind.Is4() == ipv6 {
					return fmt.Errorf("uplink %v: %v belongs to the other address family", id, u.Bind)
				}
			}
			for _, other := range uplinks {
				if other.ID.IsIPv6() == ipv6 && overlap(other, u) {
					return fmt.Errorf("uplinks %v and %v can't share port %d: give each of them its own Interface, its own Bind, or its own Port", other.ID, id, u.Port)
				}
			}
			uplinks = append(uplinks, u)
		}
		return nil
	}
	if af.IPv4 {
		if err := add(false, t.V4); err != nil {
			return nil, err
		}
	}
	if af.IPv6 {
		if err := add(true, t.V6); err != nil {
			return nil, err
		}
	}
	if len(uplinks) == 0 {
		return nil, fmt.Errorf("Uplinks: no uplink in an enabled address family")
	}
	sort.Slice(uplinks, func(i, j int) bool { return uplinks[i].ID < uplinks[j].ID })
	return uplinks, nil
}

// overlap reports whether the system refuses to open both sockets.
func overlap(a, b conn.Uplink) bool {
	if a.Port != b.Port || a.Port == 0 {
		return false
	}
	// Other systems open the socket before they bind it to an interface.
	if runtime.GOOS == "linux" && a.Interface != "" && b.Interface != "" && a.Interface != b.Interface {
		return false
	}
	return !a.Bind.IsValid() || !b.Bind.IsValid() || a.Bind == b.Bind
}

// ByUplink returns the endpoints by the uplink ID of the peer.
func (t EndpointTable) ByUplink() (map[conn.UplinkID]string, error) {
	ret := make(map[conn.UplinkID]string)
	for i, table := range []map[uint8]string{t.V4, t.V6} {
		for isp, url := range table {
			id, err := uplinkID(i == 1, isp)
			if err != nil {
				return nil, fmt.Errorf("Endpoints: %w", err)
			}
			ret[id] = url
		}
	}
	return ret, nil
}

// Set stores the endpoint of an uplink.
func (t *EndpointTable) Set(id conn.UplinkID, url string) {
	table := &t.V4
	if id.IsIPv6() {
		table = &t.V6
	}
	if *table == nil {
		*table = make(map[uint8]string)
	}
	(*table)[id.ISP()] = url
}

func (t EndpointTable) Clone() EndpointTable {
	return EndpointTable{V4: maps.Clone(t.V4), V6: maps.Clone(t.V6)}
}
