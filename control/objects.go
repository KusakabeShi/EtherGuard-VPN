/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package control

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/linkstate"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// Kind of an object.
type Kind uint8

const (
	KindParams Kind = 1 + iota // from the supernode
	KindPeers
	KindPSKs
	KindRoutes
	KindReport // from the edge
	kinds
)

func (k Kind) String() string {
	switch k {
	case KindParams:
		return "Params"
	case KindPeers:
		return "Peers"
	case KindPSKs:
		return "PSKs"
	case KindRoutes:
		return "Routes"
	case KindReport:
		return "Report"
	}
	return fmt.Sprintf("Kind(%d)", uint8(k))
}

// Params are the settings of the supernode for an edge. The units are the same as in the config.
type Params struct {
	SendPingInterval          float64
	PeerAliveTimeout          float64
	DampingFilterRadius       uint64
	AdditionalCost            float64 // -1: the edge uses its own
	JitterTolerance           float64
	JitterToleranceMultiplier float64
	RecalculateCoolDown       float64
}

// Peers are all edges.
type Peers struct {
	UsePSK bool // with keys from PSKs
	Peers  []Peer
}

type Peer struct {
	ID        mtypes.Vertex
	PubKey    string
	Endpoints []Endpoint `json:",omitempty"`
}

type Endpoint struct {
	Uplink conn.UplinkID
	Addr   netip.AddrPort
	Local  bool `json:",omitempty"` // reported by the edge itself
}

// PSKs are the preshared keys of one edge for the connections with the others.
type PSKs map[mtypes.Vertex]string

// Report is what an edge knows about itself.
type Report struct {
	linkstate.Report
	Local []Endpoint `json:",omitempty"`
}

// Routes is a compact NextHopTable. Next[i][j] is the next hop from IDs[i] to IDs[j]: its index in IDs + 1, or 0.
type Routes struct {
	IDs  []mtypes.Vertex
	Next [][]int
}

func NewRoutes(table mtypes.NextHopTable) (r Routes) {
	index := make(map[mtypes.Vertex]int)
	add := func(id mtypes.Vertex) {
		if _, ok := index[id]; !ok {
			index[id] = 0
			r.IDs = append(r.IDs, id)
		}
	}
	for src, row := range table {
		add(src)
		for dst, next := range row {
			add(dst)
			add(next)
		}
	}
	slices.Sort(r.IDs)
	for i, id := range r.IDs {
		index[id] = i + 1
	}
	r.Next = make([][]int, len(r.IDs))
	for i, src := range r.IDs {
		r.Next[i] = make([]int, len(r.IDs))
		for j, dst := range r.IDs {
			if next, ok := table[src][dst]; ok {
				r.Next[i][j] = index[next]
			}
		}
	}
	return
}

func (r *Routes) Table() (mtypes.NextHopTable, error) {
	table := make(mtypes.NextHopTable, len(r.IDs))
	if len(r.Next) != len(r.IDs) {
		return nil, errors.New("invalid routes")
	}
	for i, src := range r.IDs {
		if len(r.Next[i]) != len(r.IDs) {
			return nil, errors.New("invalid routes")
		}
		row := make(map[mtypes.Vertex]mtypes.Vertex, len(r.IDs))
		for j, next := range r.Next[i] {
			if next < 0 || next > len(r.IDs) {
				return nil, errors.New("invalid routes")
			}
			if next > 0 {
				row[r.IDs[j]] = r.IDs[next-1]
			}
		}
		table[src] = row
	}
	return table, nil
}

// Object is a version of something that is sent to the other side. It can be used in several sessions.
type Object struct {
	version uint64 // hash of wire
	wire    []byte // the first byte tells whether the rest is compressed
}

const (
	wirePlain = iota
	wireDeflate
)

// NewObject encodes the content.
func NewObject(content any) (*Object, error) {
	b, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	wire := append([]byte{wirePlain}, b...)
	if len(wire) > chunkSize {
		buf := bytes.NewBuffer([]byte{wireDeflate})
		w, _ := flate.NewWriter(buf, flate.BestSpeed)
		w.Write(b)
		w.Close()
		if buf.Len() < len(wire) {
			wire = buf.Bytes()
		}
	}
	return &Object{hash(wire), wire}, nil
}

// Equal reports whether both have the same content. Both may be nil.
func (o *Object) Equal(p *Object) bool {
	if o == nil || p == nil {
		return o == p
	}
	return o.version == p.version
}

func hash(b []byte) uint64 {
	sum := sha256.Sum256(b)
	return be.Uint64(sum[:])
}

func decode(wire []byte, version uint64, maxSize int) ([]byte, error) {
	if hash(wire) != version {
		return nil, errors.New("wrong hash")
	}
	if wire[0] == wirePlain {
		return wire[1:], nil
	}
	// Compressed data may be up to 32 times as long.
	limit := int64(maxSize) * 32
	b, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(wire[1:])), limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("too long")
	}
	return b, err
}
