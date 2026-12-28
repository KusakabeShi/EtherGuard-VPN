package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// A node with SkipLocalIP must not remove the local IPs from the info sent to other nodes.
func TestPeerinfoSkipLocalIPDoesNotAffectOthers(t *testing.T) {
	httpobj.http_sconfig = &mtypes.SuperConfig{}
	httpobj.http_PeerInfo_hash = stateHash([]byte("state"))
	httpobj.http_PeerID2Info = map[mtypes.Vertex]mtypes.SuperPeerInfo{
		1: {NodeID: 1, PubKey: "pk1", SkipLocalIP: true},
		2: {NodeID: 2, PubKey: "pk2"},
	}
	httpobj.http_PeerState = map[string]*PeerState{"pk1": {}, "pk2": {}}
	httpobj.http_PeerInfo = mtypes.API_Peers{
		"pk3": {NodeID: 3, Connurl: &mtypes.API_connurl{LocalV4: map[string]float64{"192.0.2.1:3001": 100}}},
	}
	localIPs := func(id, pubkey string) int {
		q := url.Values{"NodeID": {id}, "PubKey": {pubkey}, "State": {httpobj.http_PeerInfo_hash}}
		w := httptest.NewRecorder()
		edge_get_peerinfo(w, httptest.NewRequest("GET", "/edge/peerinfo?"+q.Encode(), nil))
		var peers mtypes.API_Peers
		if err := json.Unmarshal(w.Body.Bytes(), &peers); err != nil {
			t.Fatalf("%v: %s", err, w.Body)
		}
		return len(peers["pk3"].Connurl.LocalV4)
	}
	if n := localIPs("1", "pk1"); n != 0 {
		t.Errorf("node with SkipLocalIP got %d local IPs", n)
	}
	if n := localIPs("2", "pk2"); n != 1 {
		t.Errorf("node without SkipLocalIP got %d local IPs, want 1", n)
	}
}
