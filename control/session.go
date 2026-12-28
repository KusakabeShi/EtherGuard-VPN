/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

// Package control is the protocol between edges and supernodes. It runs inside of the encrypted
// tunnel, so messages may be lost, but the sender is known.
//
// Both sides offer the current version of some objects, for example the supernode the routes and the
// edge its measurements. A Hello says which versions a side offers and which ones it has got. Whoever
// misses something asks for it until it is complete. So nothing but the current state matters, and
// neither lost messages nor restarts need special care.
//
// The package has no timers and no sockets, see Session.Tick.
package control

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// MaxMessage is the maximum length of a message. It is not fragmented if the path MTU is 1280 or more.
const MaxMessage = 1180

const (
	msgHello = 1 + iota // hello as JSON
	msgGet              // get as JSON
	msgChunk            // kind (1 byte), version (8), index (2), data
)

const (
	// Every message starts with its type, the version of the sender and its length, because WireGuard
	// adds padding.
	headerLen      = 1 + 2 + 2
	chunkHeaderLen = 1 + 8 + 2
	chunkSize      = MaxMessage - headerLen - chunkHeaderLen

	pushChunks   = 4  // small objects are sent together with the Hello
	chunksPerGet = 32 // what may be on its way at the same time
	getTimeout   = 250 * time.Millisecond
	maxTimeout   = 4 * time.Second
	maxGets      = 10 // without any answer

	announceInterval    = time.Second
	maxAnnounceInterval = 16 * time.Second
	maxAnnounces        = 8 // without any answer
)

var (
	errMalformed = errors.New("malformed message")
	be           = binary.BigEndian
)

// VersionError is returned if the other side has an incompatible version.
type VersionError struct{ Remote, Local [2]uint8 }

func (e VersionError) Error() string {
	return fmt.Sprintf("version %d.%d is not compatible with version %d.%d of this node", e.Remote[0], e.Remote[1], e.Local[0], e.Local[1])
}

// Status is sent with every Hello.
type Status struct {
	Node mtypes.Vertex // NodeID of an edge

	// Supernode: the number of connected edges, and when it changed (Unix time in ms).
	Edges int   `json:",omitempty"`
	Since int64 `json:",omitempty"`

	// The supernode doesn't want this edge if Error is not empty. Code is the exit code for the edge.
	Error string `json:",omitempty"`
	Code  int    `json:",omitempty"`
}

type hello struct {
	Session uint32 // changes with each start
	Count   uint32
	Reply   bool `json:",omitempty"` // wants an answer
	Status  Status
	Offers  []ref `json:",omitempty"`
	Have    []ref `json:",omitempty"`
}

type ref struct {
	Kind    Kind
	Version uint64
	Size    int  `json:",omitempty"`
	Pushed  bool `json:",omitempty"` // the chunks follow without being asked for
}

type get struct {
	Kind    Kind
	Version uint64
	Chunks  []uint16
}

type download struct {
	ref
	chunks    [][]byte
	missing   int
	requested map[uint16]bool // missing ones of the last request
	next      time.Time
	tries     int
	progress  bool // since the last request
}

// Session is the connection with one node. All methods may be called concurrently.
type Session struct {
	// Reject may be set by a supernode. It returns why it doesn't want an edge with this status, or "".
	Reject func(remote Status) (reason string, code int)

	version [2]uint8
	accept  []Kind
	maxSize int

	mu       sync.Mutex
	id       uint32
	count    uint32
	status   Status
	offers   map[Kind]*Object
	have     map[Kind]uint64
	received map[Kind][]byte // until Take
	gets     map[Kind]*download

	changed   bool // the other side doesn't know it yet
	announces int
	announce  time.Time // next one

	heard      time.Time
	remote     hello // the last one
	remoteHave map[Kind]uint64
}

// NewSession returns a session which accepts these objects, up to maxSize bytes each.
func NewSession(version [2]uint8, maxSize int, accept ...Kind) *Session {
	var b [4]byte
	rand.Read(b[:])
	return &Session{
		version: version, accept: accept, maxSize: maxSize, id: be.Uint32(b[:]),
		offers: make(map[Kind]*Object), have: make(map[Kind]uint64), received: make(map[Kind][]byte),
		gets: make(map[Kind]*download), remoteHave: make(map[Kind]uint64),
	}
}

// Offer replaces an object. It is sent to the other side as soon as possible.
func (s *Session) Offer(kind Kind, o *Object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.offers[kind]; old != nil && old.version == o.version {
		return
	}
	s.offers[kind] = o
	s.changed = true
}

// SetStatus replaces the status.
func (s *Session) SetStatus(status Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != status {
		s.status = status
		s.changed = true
	}
}

// Take returns an object which has arrived since the last call.
func (s *Session) Take(kind Kind) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.received[kind]
	delete(s.received, kind)
	return data, ok
}

// Remote returns the status of the other side and when it was heard for the last time.
func (s *Session) Remote() (Status, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remote.Status, s.heard
}

// RemoteHas reports whether the other side has a version of this object, not necessarily the current one.
func (s *Session) RemoteHas(kind Kind) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.remoteHave[kind]
	return ok
}

func (s *Session) message(kind uint8, body []byte) []byte {
	msg := append(make([]byte, 0, headerLen+len(body)), kind, s.version[0], s.version[1])
	msg = be.AppendUint16(msg, uint16(headerLen+len(body)))
	return append(msg, body...)
}

func (s *Session) jsonMessage(kind uint8, body any) []byte {
	b, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return s.message(kind, b)
}

// Hello returns a message the other side has to answer.
func (s *Session) Hello() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hello(true, false)
}

func (s *Session) hello(reply, push bool) []byte {
	s.count++
	h := hello{Session: s.id, Count: s.count, Reply: reply, Status: s.status}
	if s.Reject != nil && !s.heard.IsZero() && h.Status.Error == "" {
		h.Status.Error, h.Status.Code = s.Reject(s.remote.Status)
	}
	for kind := Kind(1); kind < kinds; kind++ {
		if o := s.offers[kind]; o != nil {
			h.Offers = append(h.Offers, ref{kind, o.version, len(o.wire), push && s.pushes(kind)})
		}
		if v, ok := s.have[kind]; ok {
			h.Have = append(h.Have, ref{Kind: kind, Version: v})
		}
	}
	return s.jsonMessage(msgHello, h)
}

func (s *Session) outdated(kind Kind) bool {
	o := s.offers[kind]
	return o != nil && s.remoteHave[kind] != o.version
}

func (s *Session) pushes(kind Kind) bool {
	return s.outdated(kind) && len(s.offers[kind].wire) <= pushChunks*chunkSize
}

// Tick returns the messages that are due. It has to be called several times per second.
func (s *Session) Tick(now time.Time) (msgs [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heard.IsZero() {
		return nil
	}
	outdated := false
	for kind := range s.offers {
		outdated = outdated || s.outdated(kind)
	}
	if s.changed {
		s.announces, s.announce = 0, now
	}
	if (s.changed || outdated) && !now.Before(s.announce) && s.announces < maxAnnounces {
		s.changed = false
		s.announce = now.Add(min(announceInterval<<s.announces, maxAnnounceInterval))
		s.announces++
		msgs = append(msgs, s.hello(false, true))
		for kind := Kind(1); kind < kinds; kind++ {
			if o := s.offers[kind]; o != nil && s.pushes(kind) {
				for i := 0; i < chunkCount(len(o.wire)); i++ {
					msgs = append(msgs, s.chunk(kind, o, i))
				}
			}
		}
	}
	return append(msgs, s.requests(now)...)
}

func chunkCount(size int) int { return (size + chunkSize - 1) / chunkSize }

func (s *Session) chunk(kind Kind, o *Object, i int) []byte {
	data := o.wire[i*chunkSize : min((i+1)*chunkSize, len(o.wire))]
	b := make([]byte, 0, chunkHeaderLen+len(data))
	b = append(b, uint8(kind))
	b = be.AppendUint64(b, o.version)
	b = be.AppendUint16(b, uint16(i))
	return s.message(msgChunk, append(b, data...))
}

// requests asks for missing chunks, again if there was no answer.
func (s *Session) requests(now time.Time) (msgs [][]byte) {
	for kind := Kind(1); kind < kinds; kind++ {
		d := s.gets[kind]
		if d == nil {
			continue
		}
		if d.requested != nil && len(d.requested) == 0 { // all have arrived
			d.requested, d.next = nil, now
		}
		if now.Before(d.next) {
			continue
		}
		if d.progress {
			d.progress, d.tries = false, 0
		}
		if d.tries >= maxGets {
			delete(s.gets, kind) // starts again with the next Hello
			continue
		}
		d.next = now.Add(min(getTimeout<<d.tries, maxTimeout))
		d.tries++
		d.requested = make(map[uint16]bool)
		g := get{Kind: kind, Version: d.Version}
		for i, c := range d.chunks {
			if c == nil {
				g.Chunks = append(g.Chunks, uint16(i))
				d.requested[uint16(i)] = true
				if len(g.Chunks) == chunksPerGet {
					break
				}
			}
		}
		msgs = append(msgs, s.jsonMessage(msgGet, g))
	}
	return
}

// Receive processes a message and returns the answers. They should use the link it came from.
func (s *Session) Receive(msg []byte, now time.Time) ([][]byte, error) {
	if len(msg) < headerLen {
		return nil, errMalformed
	}
	if v := [2]uint8(msg[1:3]); v != s.version {
		return nil, VersionError{v, s.version}
	}
	length := int(be.Uint16(msg[3:]))
	if length < headerLen || length > len(msg) {
		return nil, errMalformed
	}
	body := msg[headerLen:length]
	s.mu.Lock()
	defer s.mu.Unlock()
	switch msg[0] {
	case msgHello:
		var h hello
		if err := json.Unmarshal(body, &h); err != nil {
			return nil, err
		}
		return s.receiveHello(&h, now), nil
	case msgGet:
		var g get
		if err := json.Unmarshal(body, &g); err != nil {
			return nil, err
		}
		o := s.offers[g.Kind]
		if o == nil || o.version != g.Version || len(g.Chunks) > chunksPerGet {
			return nil, nil // it learns about the new version from the next Hello
		}
		s.announces, s.announce = 0, now.Add(announceInterval) // it is busy with the download
		var msgs [][]byte
		for _, i := range g.Chunks {
			if int(i) < chunkCount(len(o.wire)) {
				msgs = append(msgs, s.chunk(g.Kind, o, int(i)))
			}
		}
		return msgs, nil
	case msgChunk:
		if len(body) < chunkHeaderLen {
			return nil, errMalformed
		}
		return s.receiveChunk(Kind(body[0]), be.Uint64(body[1:]), be.Uint16(body[9:]), body[chunkHeaderLen:], now)
	}
	return nil, errMalformed
}

func (s *Session) receiveHello(h *hello, now time.Time) (msgs [][]byte) {
	if h.Session != s.remote.Session || h.Count > s.remote.Count {
		if h.Session != s.remote.Session || now.Sub(s.heard) > maxAnnounceInterval {
			s.announces, s.announce = 0, now
		}
		s.heard = now
		s.remote = *h
		clear(s.remoteHave)
		for _, r := range h.Have {
			s.remoteHave[r.Kind] = r.Version
		}
		offered := make(map[Kind]bool)
		for _, r := range h.Offers {
			offered[r.Kind] = true
			if slices.Contains(s.accept, r.Kind) {
				s.offered(r, now)
			}
		}
		for kind := range s.gets {
			if !offered[kind] {
				delete(s.gets, kind)
			}
		}
	}
	if h.Reply {
		msgs = append(msgs, s.hello(false, false))
	}
	return append(msgs, s.requests(now)...)
}

func (s *Session) offered(r ref, now time.Time) {
	if v, ok := s.have[r.Kind]; ok && v == r.Version {
		delete(s.gets, r.Kind)
		return
	}
	d := s.gets[r.Kind]
	if (d != nil && d.Version == r.Version && d.Size == r.Size) || r.Size <= 0 || r.Size > s.maxSize || chunkCount(r.Size) > 1<<16 {
		return
	}
	d = &download{ref: r, chunks: make([][]byte, chunkCount(r.Size)), missing: chunkCount(r.Size), next: now}
	if r.Pushed {
		d.next = now.Add(getTimeout)
	}
	s.gets[r.Kind] = d
}

func (s *Session) receiveChunk(kind Kind, version uint64, index uint16, data []byte, now time.Time) ([][]byte, error) {
	d := s.gets[kind]
	if d == nil || d.Version != version {
		return nil, nil
	}
	if i := int(index); i >= len(d.chunks) || len(data) != min(chunkSize, d.Size-i*chunkSize) {
		return nil, errMalformed
	}
	if d.chunks[index] == nil {
		d.chunks[index] = slices.Clone(data)
		d.missing--
		d.progress = true
		delete(d.requested, index)
	}
	if d.missing > 0 {
		return s.requests(now), nil
	}
	delete(s.gets, kind)
	content, err := decode(slices.Concat(d.chunks...), version, s.maxSize)
	if err != nil {
		return nil, fmt.Errorf("%v: %w", kind, err)
	}
	s.have[kind] = version
	s.received[kind] = content
	return [][]byte{s.hello(false, false)}, nil // so that the other side doesn't send it again
}

// Describe returns the content of a message for the log.
func Describe(msg []byte) string {
	if len(msg) < headerLen || int(be.Uint16(msg[3:])) > len(msg) || be.Uint16(msg[3:]) < headerLen {
		return "malformed"
	}
	body := msg[headerLen:be.Uint16(msg[3:])]
	switch {
	case msg[0] == msgHello:
		return "Hello " + string(body)
	case msg[0] == msgGet:
		return "Get " + string(body)
	case msg[0] == msgChunk && len(body) >= chunkHeaderLen:
		return fmt.Sprintf("Chunk %v %d #%d", Kind(body[0]), be.Uint64(body[1:]), be.Uint16(body[9:]))
	}
	return "unknown"
}
