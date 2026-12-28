/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package linkstate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// MaxMessage is the maximum length of a message. It is not fragmented if the path MTU is 1280 or more.
const MaxMessage = 1180

const (
	msgHello   = 1 + iota // measures the latency
	msgReply              // answer to msgHello
	msgUpdate             // LSAs which must be acknowledged
	msgData               // LSAs which were requested
	msgAck                // IDs and sequence numbers of received LSAs
	msgList               // asks for the IDs of the LSAs of a neighbor, from some ID on
	msgIDs                // answer to msgList
	msgRequest            // asks for LSAs
)

// Every message starts with its type, the version of the sender and its length, because WireGuard adds padding.
const headerLen = 1 + 2 + 2

const (
	kindLinks = 1 + iota // the measured links to neighbors
	kindPeers            // keys and addresses of neighbors
)

type Key [32]byte

// lsaID identifies an LSA in messages: the first 8 bytes of the public key, kind, part.
type lsaID [10]byte

func (id lsaID) kind() uint8 { return id[8] }

func newID(origin Key, kind, part uint8) (id lsaID) {
	copy(id[:8], origin[:])
	id[8], id[9] = kind, part
	return
}

// lsa is what one node says about itself. The parts of a node are independent of each other, so
// that each fits into a packet.
type lsa struct {
	id     lsaID
	origin Key
	node   mtypes.Vertex
	seq    uint64
	links  linksBody
	peers  []Peer
	raw    []byte // with signature
}

type linksBody struct {
	clock uint32 // changes when the clock of this node starts again
	cost  uint32 // µs, for passing through this node
	links []link
}

// link is a one-way measurement: receive time at the clock of the neighbor - send time at the own clock.
type link struct {
	to      mtypes.Vertex
	clock   uint32 // the clock of the neighbor
	latency int64  // µs
}

// Peer tells other nodes how to connect to a node.
type Peer struct {
	ID        mtypes.Vertex
	Key       Key
	Endpoints []Endpoint

	Live bool // for SetNeighbors only: there is a connection, so a hello can arrive
}

type Endpoint struct {
	Uplink conn.UplinkID
	Addr   netip.AddrPort
}

const (
	lsaHeaderLen     = 1 + 1 + 32 + 2 + 8
	linksHeaderLen   = 4 + 4
	linkLen          = 2 + 4 + 8
	maxLSA           = MaxMessage - headerLen - 4
	maxLSABody       = maxLSA - lsaHeaderLen - signatureLen
	maxLinksPerPart  = (maxLSABody - linksHeaderLen) / linkLen
	maxPeerEndpoints = 16
)

const signatureContext = "EtherGuard LSA\x00"

var (
	errMalformed = errors.New("malformed message")
	errSignature = errors.New("wrong signature")
	be           = binary.BigEndian
)

// encode signs the LSA and sets raw.
func (l *lsa) encode(s *signer) {
	b := make([]byte, 0, maxLSA)
	b = append(b, l.id[8:]...)
	b = append(b, l.origin[:]...)
	b = be.AppendUint16(b, uint16(l.node))
	b = be.AppendUint64(b, l.seq)
	switch l.id.kind() {
	case kindLinks:
		b = be.AppendUint32(b, l.links.clock)
		b = be.AppendUint32(b, l.links.cost)
		for _, k := range l.links.links {
			b = be.AppendUint16(b, uint16(k.to))
			b = be.AppendUint32(b, k.clock)
			b = be.AppendUint64(b, uint64(k.latency))
		}
	case kindPeers:
		for _, p := range l.peers {
			b = appendPeer(b, p)
		}
	}
	l.raw = append(b, s.sign(append([]byte(signatureContext), b...))...)
}

func appendPeer(b []byte, p Peer) []byte {
	b = be.AppendUint16(b, uint16(p.ID))
	b = append(b, p.Key[:]...)
	b = append(b, uint8(len(p.Endpoints)))
	for _, e := range p.Endpoints {
		b = append(b, uint8(e.Uplink))
		b = append(b, e.Addr.Addr().AsSlice()...)
		b = be.AppendUint16(b, e.Addr.Port())
	}
	return b
}

// reader reads fields until the data ends. After that, it returns zeros and err is set.
type reader struct {
	b   []byte
	err error
}

func (r *reader) bytes(n int) []byte {
	if len(r.b) < n {
		r.b, r.err = nil, errMalformed
		return make([]byte, n)
	}
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}
func (r *reader) u8() uint8   { return r.bytes(1)[0] }
func (r *reader) u16() uint16 { return be.Uint16(r.bytes(2)) }
func (r *reader) u32() uint32 { return be.Uint32(r.bytes(4)) }
func (r *reader) u64() uint64 { return be.Uint64(r.bytes(8)) }
func (r *reader) id() (id lsaID) {
	copy(id[:], r.bytes(len(id)))
	return
}

// parseHeader reads only what is necessary to know if the LSA is new.
func parseHeader(raw []byte) (*lsa, error) {
	if len(raw) < lsaHeaderLen+signatureLen || len(raw) > maxLSA {
		return nil, errMalformed
	}
	r := reader{b: raw}
	kind, part := r.u8(), r.u8()
	l := &lsa{origin: Key(r.bytes(32)), raw: raw}
	l.node = mtypes.Vertex(r.u16())
	l.seq = r.u64()
	l.id = newID(l.origin, kind, part)
	if l.node >= mtypes.NodeID_Special || (kind != kindLinks && kind != kindPeers) {
		return nil, errMalformed
	}
	return l, nil
}

// parseBody checks the signature and reads the rest.
func (l *lsa) parseBody() error {
	signed := len(l.raw) - signatureLen
	if !verify(l.origin, append([]byte(signatureContext), l.raw[:signed]...), l.raw[signed:]) {
		return errSignature
	}
	r := reader{b: l.raw[lsaHeaderLen:signed]}
	switch l.id.kind() {
	case kindLinks:
		l.links.clock = r.u32()
		l.links.cost = r.u32()
		for len(r.b) > 0 {
			k := link{to: mtypes.Vertex(r.u16()), clock: r.u32(), latency: int64(r.u64())}
			if k.latency > maxLatency || k.latency < -maxLatency {
				return errMalformed
			}
			l.links.links = append(l.links.links, k)
		}
	case kindPeers:
		for len(r.b) > 0 {
			p := Peer{ID: mtypes.Vertex(r.u16()), Key: Key(r.bytes(32))}
			for n := r.u8(); n > 0 && r.err == nil; n-- {
				e := Endpoint{Uplink: conn.UplinkID(r.u8())}
				size := 4
				if e.Uplink.IsIPv6() {
					size = 16
				}
				addr, _ := netip.AddrFromSlice(r.bytes(size))
				e.Addr = netip.AddrPortFrom(addr, r.u16())
				if e.Uplink.Valid() && addr.IsValid() && !addr.IsUnspecified() && !addr.IsMulticast() && e.Addr.Port() != 0 {
					p.Endpoints = append(p.Endpoints, e)
				}
			}
			if p.ID < mtypes.NodeID_Special {
				l.peers = append(l.peers, p)
			}
		}
	}
	return r.err
}

// lifetimes are sent in seconds
func toSeconds(d time.Duration) uint16 { return uint16(min(max(d/time.Second, 0), 0xffff)) }

// Describe returns the type of a message for logs.
func Describe(msg []byte) string {
	names := []string{msgHello: "Hello", msgReply: "Reply", msgUpdate: "Update", msgData: "Data", msgAck: "Ack", msgList: "List", msgIDs: "IDs", msgRequest: "Request"}
	if len(msg) < headerLen || msg[0] == 0 || int(msg[0]) >= len(names) {
		return "LinkState: Parse failed"
	}
	return fmt.Sprintf("LinkState %v Len:%v", names[msg[0]], len(msg))
}
