/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package supernode

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/device"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	yaml "gopkg.in/yaml.v2"
)

// State is the answer of super/state. All values are in seconds.
type State struct {
	PeerInfo  map[mtypes.Vertex]PeerState
	Infinity  float64
	Edges     mtypes.DistTable // measured
	Edges_Nh  mtypes.DistTable // with AdditionalCost
	NhTable   mtypes.NextHopTable
	Dist      mtypes.DistTable // along the routes, with AdditionalCost
	Dist_noAC mtypes.DistTable
}

type PeerState struct {
	Name     string
	LastSeen string
}

// ManageHandler returns the HTTP API for the administrator.
func (s *Server) ManageHandler() http.Handler {
	prefix := s.config.API_Prefix
	if prefix != "" && prefix[0] != '/' {
		prefix = "/" + prefix
	}
	mux := http.NewServeMux()
	mux.HandleFunc(prefix+"/manage/peer/add", s.managePeerAdd)
	mux.HandleFunc(prefix+"/manage/peer/del", s.managePeerDel)
	mux.HandleFunc(prefix+"/manage/peer/update", s.managePeerUpdate)
	mux.HandleFunc(prefix+"/manage/super/state", s.manageSuperState)
	mux.HandleFunc(prefix+"/manage/super/update", s.manageSuperUpdate)
	return mux
}

func answer(w http.ResponseWriter, code int, format string, args ...any) {
	w.WriteHeader(code)
	fmt.Fprintf(w, format, args...)
}

// params are the parameters of a request. After an error, which was sent to the client already, ok is false.
type params struct {
	w  http.ResponseWriter
	r  *http.Request
	ok bool
}

// newParams checks the password. An empty one in the config turns the function off.
func newParams(w http.ResponseWriter, r *http.Request, password string) *params {
	p := &params{w, r, true}
	r.ParseForm()
	given := r.URL.Query()["Password"]
	if len(given) == 0 {
		p.fail(http.StatusBadRequest, "Paramater Password: Missing paramater.")
	} else if password == "" || subtle.ConstantTimeCompare([]byte(given[0]), []byte(password)) != 1 {
		p.fail(http.StatusUnauthorized, "Paramater Password: Wrong password")
	}
	return p
}

func (p *params) fail(code int, format string, args ...any) {
	if p.ok {
		answer(p.w, code, format, args...)
	}
	p.ok = false
}

func (p *params) has(key string) bool { return p.ok && p.r.Form.Has(key) }

func (p *params) str(key string) string {
	if p.ok && !p.r.Form.Has(key) {
		p.fail(http.StatusBadRequest, "Paramater %v: Missing paramater.", key)
	}
	return p.r.Form.Get(key)
}

func (p *params) float(key string) float64 {
	v, err := strconv.ParseFloat(p.str(key), 64)
	if err != nil || v != v {
		p.fail(http.StatusBadRequest, "Paramater %v: Can't convert to type float64", key)
	}
	return v
}

func (p *params) uint(key string) uint64 {
	v, err := strconv.ParseUint(p.str(key), 10, 64)
	if err != nil {
		p.fail(http.StatusBadRequest, "Paramater %v: Can't convert to type uint64", key)
	}
	return v
}

func (p *params) node(key string) mtypes.Vertex {
	v, err := strconv.ParseUint(p.str(key), 10, 16)
	if err != nil {
		p.fail(http.StatusBadRequest, "Paramater %v: Can't convert to type uint16", key)
	}
	return mtypes.Vertex(v)
}

func (p *params) bool(key string) bool { return strings.EqualFold(p.str(key), "true") }

// change locks the server for a change of its config. The returned function unlocks it and writes the config
// file, if save was called. Edges don't have to wait for a slow disk, because s.mu isn't locked meanwhile.
func (s *Server) change() func() {
	s.saving.Lock() // keeps the order of the files
	s.mu.Lock()
	return func() {
		b := s.unsaved
		s.unsaved = nil
		s.mu.Unlock()
		defer s.saving.Unlock()
		if b == nil {
			return
		}
		if err := os.WriteFile(s.configPath, b, 0o600); err != nil { // keeps the permissions of an existing file
			s.log.Errorf("Failed to save config: %v", err)
		}
	}
}

// save lets the function returned by change write the current config.
func (s *Server) save() {
	b, err := yaml.Marshal(s.config)
	if err != nil {
		s.log.Errorf("Failed to save config: %v", err)
		return
	}
	s.unsaved = b
}

func (s *Server) manageSuperState(w http.ResponseWriter, r *http.Request) {
	if !newParams(w, r, s.config.Passwords.ShowState).ok {
		return
	}
	s.mu.Lock()
	st := State{PeerInfo: make(map[mtypes.Vertex]PeerState), Infinity: mtypes.Infinity}
	for _, info := range s.config.Peers {
		if e := s.edges[info.NodeID]; e != nil {
			st.PeerInfo[info.NodeID] = PeerState{info.Name, e.seen.String()}
		}
	}
	res := s.result // its content doesn't change
	s.mu.Unlock()
	res.fill(&st)
	b, err := json.Marshal(st)
	if err != nil {
		answer(w, http.StatusInternalServerError, "%v", err)
		return
	}
	w.Write(b)
}

func (res *result) fill(st *State) {
	st.NhTable = res.table
	seconds := func(µs int64) float64 { return float64(µs) / 1e6 }
	st.Edges, st.Edges_Nh = make(mtypes.DistTable), make(mtypes.DistTable)
	st.Dist, st.Dist_noAC = make(mtypes.DistTable), make(mtypes.DistTable)
	for src := range res.reports {
		edges, edgesNh := make(map[mtypes.Vertex]float64), make(map[mtypes.Vertex]float64)
		dist, distNoAC := make(map[mtypes.Vertex]float64), make(map[mtypes.Vertex]float64)
		for dst := range res.reports {
			dist[dst], distNoAC[dst] = res.distance(src, dst)
			if src == dst {
				continue
			}
			edges[dst], edgesNh[dst] = mtypes.Infinity, mtypes.Infinity
			if k, ok := res.links[src][dst]; ok {
				edges[dst], edgesNh[dst] = seconds(k.Latency), seconds(k.Latency+res.reports[dst].Cost)
			}
		}
		st.Edges[src], st.Edges_Nh[src], st.Dist[src], st.Dist_noAC[src] = edges, edgesNh, dist, distNoAC
	}
}

func (res *result) distance(src, dst mtypes.Vertex) (withAC, noAC float64) {
	var latency, cost int64
	for hops := 0; src != dst; hops++ {
		next, ok := res.table[src][dst]
		k, connected := res.links[src][next]
		if !ok || !connected || hops > len(res.reports) {
			return mtypes.Infinity, mtypes.Infinity
		}
		latency += k.Latency
		cost += res.reports[next].Cost
		src = next
	}
	return float64(latency+cost) / 1e6, float64(latency) / 1e6
}

func (s *Server) managePeerAdd(w http.ResponseWriter, r *http.Request) {
	p := newParams(w, r, s.config.Passwords.AddPeer)
	info := mtypes.SuperPeerInfo{
		NodeID:         p.node("NodeID"),
		Name:           p.str("Name"),
		AdditionalCost: p.float("AdditionalCost"),
		PubKey:         p.str("PubKey"),
		SkipLocalIP:    p.bool("SkipLocalIP"),
		PSKey:          r.Form.Get("PSKey"),
	}
	if !p.ok {
		return
	}
	defer s.change()()
	for _, other := range s.config.Peers {
		switch {
		case other.NodeID == info.NodeID:
			p.fail(http.StatusConflict, "Paramater NodeID: NodeID exists")
		case other.Name == info.Name:
			p.fail(http.StatusConflict, "Paramater Name: Node name exists")
		case other.PubKey == info.PubKey:
			p.fail(http.StatusConflict, "Paramater PubKey: PubKey exists")
		}
	}
	if !p.ok {
		return
	}
	var table mtypes.NextHopTable
	if s.config.GraphRecalculateSetting.StaticMode {
		str := r.Form.Get("NextHopTable")
		if str == "" {
			answer(w, http.StatusExpectationFailed, "Paramater NextHopTable: Your NextHopTable is in static mode.\nPlease provide your new NextHopTable in \"NextHopTable\" parmater in json format")
			return
		}
		err := json.Unmarshal([]byte(str), &table)
		if err == nil {
			err = checkNhTable(table, append(slices.Clone(s.config.Peers), info))
		}
		if err != nil {
			answer(w, http.StatusExpectationFailed, "Paramater NextHopTable: \"%v\", %v", str, err)
			return
		}
	}
	if err := s.add(info); err != nil {
		answer(w, http.StatusExpectationFailed, "Error creating peer: %v", err)
		return
	}
	if table != nil {
		s.config.NextHopTable = table
	}
	s.config.Peers = append(slices.Clone(s.config.Peers), info)
	s.save()

	template := s.template
	template.NodeID = info.NodeID
	template.NodeName = info.Name
	template.PrivKey = "Your_Private_Key"
	template.DynamicRoute.AdditionalCost = info.AdditionalCost
	super := &template.DynamicRoute.SuperNode
	super.UseSuperNode = true
	super.SkipLocalIP = info.SkipLocalIP
	super.Supernodes = slices.Clone(super.Supernodes)
	if len(super.Supernodes) == 0 {
		super.Supernodes = make([]mtypes.SupernodeInfo, 1)
	}
	if len(super.Supernodes) == 1 {
		super.Supernodes[0].PubKey = s.publicKey.ToString()
	}
	for i := range super.Supernodes {
		super.Supernodes[i].PSKey = info.PSKey
	}
	template.NextHopTable = make(mtypes.NextHopTable)
	template.Peers = make([]mtypes.PeerInfo, 0)
	b, _ := yaml.Marshal(&template)
	w.Write(b)
}

func (s *Server) managePeerDel(w http.ResponseWriter, r *http.Request) {
	id := mtypes.NodeID_Invalid
	var pubkey string
	if r.URL.Query().Has("Password") {
		p := newParams(w, r, s.config.Passwords.DelPeer)
		if id = p.node("NodeID"); !p.ok {
			return
		}
	} else { // an edge which leaves the network
		key := r.URL.Query().Get("PrivKey")
		if key == "" {
			answer(w, http.StatusBadRequest, "Paramater PrivKey: Missing paramater.")
			return
		}
		private, err := device.Str2PriKey(key)
		if err != nil {
			answer(w, http.StatusInternalServerError, "Paramater PrivKey: %v", err)
			return
		}
		public := private.PublicKey()
		pubkey = public.ToString()
	}
	defer s.change()()
	i := slices.IndexFunc(s.config.Peers, func(p mtypes.SuperPeerInfo) bool { return p.NodeID == id || p.PubKey == pubkey })
	if i < 0 && pubkey != "" {
		answer(w, http.StatusNotFound, "Paramater PrivKey: \"%v\" not found", pubkey)
		return
	} else if i < 0 {
		answer(w, http.StatusNotFound, "Paramater NodeID: \"%v\" not found", id)
		return
	}
	id = s.config.Peers[i].NodeID
	s.config.Peers = slices.Delete(slices.Clone(s.config.Peers), i, i+1)
	s.remove(id)
	s.save()
	answer(w, http.StatusOK, "NodeID: %v deleted.", id.ToString())
}

func (s *Server) managePeerUpdate(w http.ResponseWriter, r *http.Request) {
	p := newParams(w, r, s.config.Passwords.UpdatePeer)
	id := p.node("NodeID")
	if !p.ok {
		return
	}
	defer s.change()()
	e := s.edges[id]
	if e == nil {
		answer(w, http.StatusNotFound, "Paramater NodeID: \"%v\" not found", id)
		return
	}
	info := e.info
	var updated []string
	if p.has("AdditionalCost") {
		info.AdditionalCost = p.float("AdditionalCost")
		updated = append(updated, fmt.Sprintf("AdditionalCost = %v", info.AdditionalCost))
	}
	if p.has("SkipLocalIP") {
		info.SkipLocalIP = p.bool("SkipLocalIP")
		updated = append(updated, fmt.Sprintf("SkipLocalIP = %v", info.SkipLocalIP))
	}
	if !p.ok {
		return
	}
	if len(updated) == 0 {
		answer(w, http.StatusOK, "NodeID: %v , no any paramater updated.\n", id.ToString())
		return
	}
	e.info = info
	s.config.Peers = slices.Clone(s.config.Peers)
	for i := range s.config.Peers {
		if s.config.Peers[i].NodeID == id {
			s.config.Peers[i] = info
		}
	}
	s.offerParams(e)
	s.refresh = time.Time{}
	s.save()
	answer(w, http.StatusOK, "NodeID: %v updated following values:\n%v\n", id.ToString(), strings.Join(updated, "\n"))
}

func (s *Server) manageSuperUpdate(w http.ResponseWriter, r *http.Request) {
	p := newParams(w, r, s.config.Passwords.UpdateSuper)
	if !p.ok {
		return
	}
	defer s.change()()
	timeout, interval, radius := s.config.PeerAliveTimeout, s.config.SendPingInterval, s.config.DampingFilterRadius
	var updated []string
	if p.has("PeerAliveTimeout") {
		timeout = p.float("PeerAliveTimeout")
		updated = append(updated, fmt.Sprintf("PeerAliveTimeout = %v", timeout))
		if timeout <= 0 {
			p.fail(http.StatusBadRequest, "Paramater PeerAliveTimeout %v: Must > 0.\n", timeout)
		}
	}
	if p.has("SendPingInterval") {
		interval = p.float("SendPingInterval")
		updated = append(updated, fmt.Sprintf("SendPingInterval = %v", interval))
	}
	if interval <= 0 || interval >= timeout {
		p.fail(http.StatusBadRequest, "Paramater SendPingInterval: Must > 0 and < %v(PeerAliveTimeout).\n", timeout)
	}
	if p.has("DampingFilterRadius") {
		radius = p.uint("DampingFilterRadius")
		updated = append(updated, fmt.Sprintf("DampingFilterRadius = %v", radius))
	}
	if !p.ok {
		return
	}
	if len(updated) == 0 {
		answer(w, http.StatusOK, "SuperNode: no any paramater updated.\n")
		return
	}
	s.config.PeerAliveTimeout, s.config.SendPingInterval, s.config.DampingFilterRadius = timeout, interval, radius
	s.device.SetAliveTimeout(mtypes.S2TD(timeout))
	for _, e := range s.edges {
		s.offerParams(e)
	}
	s.save()
	answer(w, http.StatusOK, "Supernode: updated following values:\n%v\n", strings.Join(updated, "\n"))
}
