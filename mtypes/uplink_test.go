/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package mtypes

import (
	"strings"
	"testing"

	yaml "gopkg.in/yaml.v2"
)

func TestGetUplinks(t *testing.T) {
	for _, c := range []struct{ name, config, want string }{
		{"default", "ListenPort: 3001", "v4/1 v6/1"},
		{"disabled family", "DisabledAf: {IPv6: true}", "v4/1"},
		{"disabled family with table", "{DisabledAf: {IPv6: true}, Uplinks: {v4: {2: {}}, v6: {1: {}}}}", "v4/2"},
		{"sorted", "{ListenPort: 3001, Uplinks: {v4: {7: {Bind: 192.0.2.7}, 2: {Bind: 192.0.2.2}}, v6: {1: {}}}}", "v4/2 v4/7 v6/1"},
		{"interfaces", "{ListenPort: 3001, Uplinks: {v4: {1: {Interface: ppp0}, 2: {Interface: ppp1, Bind: 192.0.2.2}}}}", "v4/1 v4/2"},
		{"own ports", "{ListenPort: 3001, Uplinks: {v4: {1: {FwMark: 1}, 2: {FwMark: 2, Port: 3002}}}}", "v4/1 v4/2"},
		{"random ports", "{Uplinks: {v4: {1: {FwMark: 1}, 2: {FwMark: 2}}}}", "v4/1 v4/2"},
		{"same port", "{ListenPort: 3001, Uplinks: {v4: {1: {FwMark: 1}, 2: {FwMark: 2}}}}", "can't share port 3001"},
		{"interface and address", "{ListenPort: 3001, Uplinks: {v4: {1: {Interface: ppp0}, 2: {Bind: 192.0.2.2}}}}", "can't share port 3001"},
		{"ISP 0", "Uplinks: {v4: {0: {}}}", "ISP number 0"},
		{"ISP 128", "Uplinks: {v6: {128: {}}}", "ISP number 128"},
		{"wrong family", "Uplinks: {v4: {1: {Bind: '2001:db8::1'}}}", "other address family"},
		{"only disabled", "{DisabledAf: {IPv6: true}, Uplinks: {v6: {1: {}}}}", "no uplink"},
	} {
		var config EdgeConfig
		if err := yaml.Unmarshal([]byte(c.config), &config); err != nil {
			t.Fatalf("%v: %v", c.name, err)
		}
		uplinks, err := config.GetUplinks()
		var ids []string
		for _, u := range uplinks {
			ids = append(ids, u.ID.String())
		}
		got := strings.Join(ids, " ")
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, c.want) || (err == nil && got != c.want) {
			t.Errorf("%v: got %q, want %q", c.name, got, c.want)
		}
	}
}

// SaveNewPeers writes the config, it must not add empty tables.
func TestEmptyTablesAreOmitted(t *testing.T) {
	text, err := yaml.Marshal(&EdgeConfig{Peers: []PeerInfo{{NodeID: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "Uplinks") || strings.Contains(string(text), "Endpoints") {
		t.Errorf("%s", text)
	}
}
