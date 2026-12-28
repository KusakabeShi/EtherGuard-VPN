/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// linkBind has one socket per uplink. Uplink IDs start at 1.
type linkBind struct {
	mu     sync.Mutex
	socks  []*net.UDPConn
	open   bool
	down   map[uint8]bool
	inits  map[[2]uint8][]byte // last initiation by tags
	nInits int
}

func newLinkBind(t *testing.T, n int) *linkBind {
	b := &linkBind{down: map[uint8]bool{}, inits: map[[2]uint8][]byte{}}
	for i := 0; i < n; i++ {
		b.socks = append(b.socks, listenLocal(t))
	}
	return b
}

func listenLocal(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (b *linkBind) sock(id uint8) *net.UDPConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.socks[id-1]
}

func (b *linkBind) addr(id uint8) netip.AddrPort {
	return b.sock(id).LocalAddr().(*net.UDPAddr).AddrPort()
}

func (b *linkBind) isDown(id uint8) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.down[id]
}

func (b *linkBind) Open(uint16) (fns []conn.ReceiveFunc, port uint16, err error) {
	b.mu.Lock()
	b.open = true
	b.mu.Unlock()
	for i := range b.socks {
		id := uint8(i + 1)
		fns = append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			for {
				s := b.sock(id)
				n, from, err := s.ReadFromUDPAddrPort(bufs[0])
				if err != nil {
					if s != b.sock(id) {
						continue // replaced
					}
					return 0, err
				}
				if b.isDown(id) {
					continue
				}
				if n == MessageInitiationSize {
					b.mu.Lock()
					b.nInits++
					b.inits[[2]uint8{bufs[0][1], bufs[0][2]}] = append([]byte(nil), bufs[0][:n]...)
					b.mu.Unlock()
				}
				sizes[0], eps[0] = n, conn.NewUplinkEndpoint(id, from)
				return 1, nil
			}
		})
	}
	return fns, 1, nil
}

func (b *linkBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open { // the device closes the bind before it opens it
		return nil
	}
	b.open = false
	for _, s := range b.socks {
		s.Close()
	}
	return nil
}
func (b *linkBind) SetMark(uint32) error                        { return nil }
func (b *linkBind) BatchSize() int                              { return 1 }
func (b *linkBind) ParseEndpoint(string) (conn.Endpoint, error) { return nil, net.ErrClosed }
func (b *linkBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e := ep.(*conn.StdNetEndpoint)
	if b.isDown(e.Uplink()) {
		return nil
	}
	for _, p := range bufs {
		if _, err := b.sock(e.Uplink()).WriteToUDPAddrPort(p, e.AddrPort); err != nil {
			return err
		}
	}
	return nil
}

type linkNode struct {
	*Device
	bind   *linkBind
	mu     sync.Mutex
	got    map[string]map[LinkKey]bool
	peer   NoisePublicKey // the only known peer
	accept bool
}

func (n *linkNode) Receive(link *Peer, bufs [][]byte, offset int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, b := range bufs {
		s := string(b[offset : offset+4])
		if n.got[s] == nil {
			n.got[s] = map[LinkKey]bool{}
		}
		n.got[s][link.Link()] = true
	}
}
func (n *linkNode) KnownPeer(pk NoisePublicKey) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.accept && pk == n.peer
}
func (n *linkNode) AcceptLink(key LinkKey) bool {
	link, err := n.NewLink(key, nil)
	if err != nil {
		return false
	}
	link.Start()
	return true
}

func (n *linkNode) allLinks() (links []*Peer) {
	n.peers.RLock()
	defer n.peers.RUnlock()
	for _, l := range n.peers.keyMap {
		links = append(links, l)
	}
	return
}

func newLinkNode(t *testing.T, uplinks int) *linkNode {
	n := &linkNode{bind: newLinkBind(t, uplinks), got: map[string]map[LinkKey]bool{}, accept: true}
	n.Device = NewDevice(tuntest.NewChannelTUN().TUN(), n.bind, NewLogger(LogLevelError, fmt.Sprint(t.Name(), " ")))
	n.SetLinkHandler(n)
	sk, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.SetPrivateKey(sk); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

// linkPair connects m uplinks of a to n uplinks of b. Only a knows where to send to.
func linkPair(t *testing.T, m, n int) (a, b *linkNode) {
	a, b = newLinkNode(t, m), newLinkNode(t, n)
	a.peer, b.peer = b.staticIdentity.publicKey, a.staticIdentity.publicKey
	for l := uint8(1); int(l) <= m; l++ {
		for r := uint8(1); int(r) <= n; r++ {
			link, err := a.NewLink(LinkKey{a.peer, l, r}, nil)
			if err != nil {
				t.Fatal(err)
			}
			link.SetEndpoint(conn.NewUplinkEndpoint(l, b.bind.addr(r)))
		}
	}
	for _, d := range []*linkNode{a, b} {
		if err := d.Up(); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range a.allLinks() {
		l.Start() // the TUN device may have brought a up before the links were added
	}
	return a, b
}

var linkSeq int

// expect sends a packet on every link of from and waits until want links of to received it.
func expect(t *testing.T, from, to *linkNode, want int, what string) {
	t.Helper()
	linkSeq++
	msg := fmt.Sprintf("%04d", linkSeq)
	for _, l := range from.allLinks() {
		elem := from.NewOutboundElement()
		l.SendElement(elem, copy(elem.Buffer()[MessageTransportOffsetContent:], msg))
	}
	received := func() int {
		to.mu.Lock()
		defer to.mu.Unlock()
		return len(to.got[msg])
	}
	for end := time.Now().Add(3 * time.Second); received() < want && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := received(); got != want {
		t.Errorf("%s: received on %d links, want %d", what, got, want)
	}
}

func (b *linkBind) initiations() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.nInits
}

func TestLinksAreIndependent(t *testing.T) {
	a, b := linkPair(t, 2, 3)
	expect(t, a, b, 6, "a to b") // b has to accept all links
	expect(t, b, a, 6, "b to a")
	a.bind.mu.Lock()
	a.bind.down[1] = true
	a.bind.mu.Unlock()
	expect(t, a, b, 3, "a to b with one uplink of a down")
	expect(t, b, a, 3, "b to a with one uplink of a down")
}

func TestLinkRoaming(t *testing.T) {
	a, b := linkPair(t, 2, 2)
	expect(t, a, b, 4, "initial")
	inits := b.bind.initiations()

	moved := listenLocal(t)
	a.bind.mu.Lock()
	old := a.bind.socks[0]
	a.bind.socks[0] = moved
	a.bind.mu.Unlock()
	old.Close()
	expect(t, a, b, 4, "a to b after a moved")
	expect(t, b, a, 4, "b to a after a moved")

	// Swap the uplinks of a. b still sends to the old addresses, so its packets reach the socket of
	// the other uplink. They are valid, but must not change which uplink a sends from.
	a.bind.mu.Lock()
	s0, s1 := a.bind.socks[0], a.bind.socks[1]
	a.bind.socks[0], a.bind.socks[1] = s1, s0
	a.bind.mu.Unlock()
	for _, s := range []*net.UDPConn{s0, s1} { // wake up the readers
		s.SetReadDeadline(time.Now())
		time.Sleep(20 * time.Millisecond)
		s.SetReadDeadline(time.Time{})
	}
	expect(t, b, a, 4, "b to a after swap")
	expect(t, a, b, 4, "a to b after swap")
	for _, l := range a.allLinks() {
		if up := l.Endpoint().(*conn.StdNetEndpoint).Uplink(); up != l.Link().Local {
			t.Errorf("link %d-%d of a uses uplink %d", l.Link().Local, l.Link().Remote, up)
		}
	}
	for _, l := range b.allLinks() {
		if got, want := l.Endpoint().(*conn.StdNetEndpoint).AddrPort, a.bind.addr(l.Link().Remote); got != want {
			t.Errorf("link %d-%d of b sends to %v, want %v", l.Link().Local, l.Link().Remote, got, want)
		}
	}
	if n := b.bind.initiations(); n != inits {
		t.Errorf("roaming caused %d new handshakes", n-inits)
	}
}

func TestInitiationIsBoundToLink(t *testing.T) {
	a, b := linkPair(t, 2, 2)
	expect(t, a, b, 4, "initial")
	time.Sleep(50 * time.Millisecond) // timestamps have a resolution of 16 ms
	for _, l := range a.allLinks() {
		if l.Link().Local == 1 && l.Link().Remote == 1 {
			l.handshake.mutex.Lock()
			l.handshake.lastSentHandshake = time.Time{}
			l.handshake.mutex.Unlock()
			l.SendHandshakeInitiation(false)
		}
	}
	time.Sleep(100 * time.Millisecond)
	b.bind.mu.Lock()
	captured := append([]byte(nil), b.bind.inits[[2]uint8{1, 1}]...)
	b.bind.mu.Unlock()

	// An attacker knows the public key of b, so it can fix mac1.
	replay := func(sender, receiver, socket uint8) bool {
		msg := append([]byte(nil), captured...)
		msg[1], msg[2] = sender, receiver
		key := blake2s.Sum256(append([]byte(WGLabelMAC1), b.staticIdentity.publicKey[:]...))
		mac, _ := blake2s.New128(key[:])
		mac.Write(msg[:MessageInitiationSize-2*blake2s.Size128])
		copy(msg[MessageInitiationSize-2*blake2s.Size128:], mac.Sum(nil))
		c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(b.bind.addr(socket)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write(msg)
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _ := c.Read(make([]byte, 200))
		return n > 0
	}
	for _, r := range [][3]uint8{{1, 1, 1}, {1, 1, 2}, {1, 2, 2}, {2, 1, 1}, {3, 1, 1}, {1, 2, 1}} {
		if replay(r[0], r[1], r[2]) {
			t.Errorf("replay as link %d-%d on uplink %d was answered", r[0], r[1], r[2])
		}
	}
	if n := len(b.allLinks()); n != 4 {
		t.Errorf("b has %d links after replays, want 4", n)
	}
}

func TestUnknownPeerIsRejected(t *testing.T) {
	a, b := linkPair(t, 1, 1)
	b.accept = false
	expect(t, a, b, 0, "unknown peer")
	if n := len(b.allLinks()); n != 0 {
		t.Errorf("b accepted %d links", n)
	}
}

func TestRemoveLinkUnderLoad(t *testing.T) {
	a, b := linkPair(t, 2, 1)
	expect(t, a, b, 2, "initial")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, l := range a.allLinks() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					l.SendElement(a.NewOutboundElement(), 1000)
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.mu.Lock()
		b.accept = false
		b.mu.Unlock()
		for _, l := range b.allLinks() {
			b.RemoveLink(l)
		}
		for _, l := range a.allLinks() {
			a.RemoveLink(l)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("RemoveLink is stuck")
	}
	close(stop)
	wg.Wait()
}
