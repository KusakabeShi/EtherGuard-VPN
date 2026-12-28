/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package conn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	wgconn "golang.zx2c4.com/wireguard/conn"
)

const uplinkCheckInterval = time.Second

var errUplinkDown = errors.New("uplink is down")

// MultiBind is a wireguard-go Bind with one socket per uplink.
//
// A socket bound to an interface stops working when the interface is recreated, which happens each
// time a PPPoE link reconnects. MultiBind watches the interfaces and opens such sockets again.
type MultiBind struct {
	listenPort uint16
	sockets    []*uplinkSocket
	byID       map[UplinkID]*uplinkSocket
	// OnChange is called when an uplink came up or its local addresses changed.
	OnChange func(UplinkID)
	Logf     func(format string, args ...any)

	mu   sync.Mutex
	stop chan struct{} // nil while closed
}

type uplinkSocket struct {
	Uplink

	mu      sync.Mutex
	closed  bool
	bind    *wgconn.StdNetBind // nil while the uplink is down
	recv    wgconn.ReceiveFunc
	changed chan struct{} // closed as soon as the fields above change
	port    uint16        // of the last socket
	ifindex int
}

var _ wgconn.Bind = (*MultiBind)(nil)

// NewMultiBind returns a Bind for these uplinks. Uplinks without a port use listenPort.
func NewMultiBind(uplinks []Uplink, listenPort uint16) *MultiBind {
	b := &MultiBind{
		listenPort: listenPort,
		byID:       make(map[UplinkID]*uplinkSocket),
		OnChange:   func(UplinkID) {},
		Logf:       func(string, ...any) {},
	}
	for _, u := range uplinks {
		s := &uplinkSocket{Uplink: u, closed: true, changed: make(chan struct{})}
		b.sockets = append(b.sockets, s)
		b.byID[u.ID] = s
	}
	return b
}

// Uplinks returns the IDs of all uplinks.
func (b *MultiBind) Uplinks() []UplinkID {
	ids := make([]UplinkID, len(b.sockets))
	for i, s := range b.sockets {
		ids[i] = s.ID
	}
	return ids
}

// UplinkPort returns the listen port of an uplink.
func (b *MultiBind) UplinkPort(id UplinkID) uint16 {
	s := b.byID[id]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.port
}

// Open implements wireguard-go's Bind. The ports are fixed by the uplinks, so it ignores its argument.
func (b *MultiBind) Open(uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stop != nil {
		return nil, 0, wgconn.ErrBindAlreadyOpen
	}
	var fns []wgconn.ReceiveFunc
	common := b.listenPort
	for _, s := range b.sockets {
		s.mu.Lock()
		s.closed = false
		err := s.openLocked(common)
		if err != nil && b.listenPort == 0 && errors.Is(err, syscall.EADDRINUSE) {
			err = s.openLocked(0) // the port chosen for another uplink isn't free here
		}
		port := s.port
		s.mu.Unlock()
		if err != nil {
			if !isTemporary(err) {
				b.closeSockets()
				return nil, 0, fmt.Errorf("uplink %v: %w", s.ID, err)
			}
			b.Logf("Uplink %v is down: %v", s.ID, err)
		}
		if common == 0 && s.Port == 0 {
			common = port // prefer the same port for all uplinks
		}
		fns = append(fns, s.receive)
	}
	b.stop = make(chan struct{})
	go b.watch(b.stop)
	return fns, common, nil
}

// isTemporary reports whether an uplink may come up later: its interface or address is missing, or
// the system has no support for its address family.
func isTemporary(err error) bool {
	var missing errNoInterface
	return errors.As(err, &missing) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)
}

type errNoInterface string

func (e errNoInterface) Error() string { return "no interface " + string(e) }

func (b *MultiBind) closeSockets() {
	for _, s := range b.sockets {
		s.mu.Lock()
		s.closed = true
		s.setLocked(nil, nil)
		s.mu.Unlock()
	}
}

// Close implements wireguard-go's Bind.
func (b *MultiBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
	}
	b.closeSockets()
	return nil
}

// setLocked replaces the socket and wakes up the receiver.
func (s *uplinkSocket) setLocked(bind *wgconn.StdNetBind, recv wgconn.ReceiveFunc) {
	if s.bind != nil {
		s.bind.Close()
	}
	s.bind, s.recv = bind, recv
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *uplinkSocket) openLocked(common uint16) error {
	port := s.Port
	if port == 0 {
		port = common
	}
	if port == 0 {
		port = s.port
	}
	s.ifindex = 0
	if s.Interface != "" {
		iface, err := net.InterfaceByName(s.Interface)
		if err != nil {
			return errNoInterface(s.Interface)
		}
		s.ifindex = iface.Index
	}
	opt := wgconn.UplinkOptions{ID: uint8(s.ID), Network: "udp4", Addr: s.Bind}
	if s.ID.IsIPv6() {
		opt.Network = "udp6"
	}
	if s.Interface != "" {
		opt.Control = bindToInterface(s.Interface)
	}
	bind := wgconn.NewUplinkBind(opt)
	fns, port, err := bind.Open(port)
	if err != nil {
		return err
	}
	if s.Interface != "" {
		err = bindOpenedToInterface(bind, s.ID.IsIPv6(), s.ifindex)
	}
	if err == nil && s.FwMark != 0 {
		err = bind.SetMark(s.FwMark)
	}
	if err != nil {
		bind.Close()
		return err
	}
	s.port = port
	s.setLocked(bind, fns[0])
	return nil
}

// receive survives the replacement of the socket. It returns an error only after Close.
func (s *uplinkSocket) receive(bufs [][]byte, sizes []int, eps []wgconn.Endpoint) (int, error) {
	for {
		s.mu.Lock()
		recv, changed, closed := s.recv, s.changed, s.closed
		s.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		if recv == nil {
			<-changed
			continue
		}
		n, err := recv(bufs, sizes, eps)
		if err == nil {
			return n, nil
		}
		select {
		case <-changed:
		case <-time.After(uplinkCheckInterval / 10):
		}
	}
}

// Send implements wireguard-go's Bind.
func (b *MultiBind) Send(bufs [][]byte, ep wgconn.Endpoint) error {
	e, ok := ep.(*wgconn.StdNetEndpoint)
	if !ok {
		return wgconn.ErrWrongEndpointType
	}
	s := b.byID[UplinkID(e.Uplink())]
	if s == nil {
		return errUplinkDown
	}
	s.mu.Lock()
	bind := s.bind
	s.mu.Unlock()
	if bind == nil {
		return errUplinkDown
	}
	err := bind.Send(bufs, e)
	var gso wgconn.ErrUDPGSODisabled
	if err != nil && !errors.As(err, &gso) && e.HasSrc() {
		// The local address which received the last packet may be gone.
		err = bind.Send(bufs, wgconn.NewUplinkEndpoint(e.Uplink(), e.AddrPort))
	}
	return err
}

// ParseEndpoint implements wireguard-go's Bind. The endpoint uses the first uplink of its address family.
func (b *MultiBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	for _, sock := range b.sockets {
		if sock.ID.IsIPv6() == !addr.Addr().Unmap().Is4() {
			return NewEndpoint(sock.ID, addr), nil
		}
	}
	return nil, errUplinkDown
}

// NewEndpoint returns the endpoint dst, reached through this uplink.
func NewEndpoint(uplink UplinkID, dst netip.AddrPort) wgconn.Endpoint {
	return wgconn.NewUplinkEndpoint(uint8(uplink), netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()))
}

// SetMark does nothing, because every uplink has its own mark.
func (b *MultiBind) SetMark(uint32) error { return nil }

// BatchSize implements wireguard-go's Bind.
func (b *MultiBind) BatchSize() int { return new(wgconn.StdNetBind).BatchSize() }

// watch repairs uplinks and reports address changes.
func (b *MultiBind) watch(stop chan struct{}) {
	last := make([]string, len(b.sockets))
	for i, s := range b.sockets {
		last[i] = s.localAddrs()
	}
	ticker := time.NewTicker(uplinkCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		for i, s := range b.sockets {
			changed := s.repair(b.listenPort, b.Logf)
			if addrs := s.localAddrs(); addrs != last[i] {
				last[i] = addrs
				changed = true
			}
			select {
			case <-stop:
				return
			default:
			}
			if changed {
				b.OnChange(s.ID)
			}
		}
	}
}

// repair opens the socket again if the uplink is down or its interface was replaced.
// It returns true if there is a new socket.
func (s *uplinkSocket) repair(common uint16, logf func(string, ...any)) bool {
	ifindex := 0
	if s.Interface != "" {
		if iface, err := net.InterfaceByName(s.Interface); err == nil {
			ifindex = iface.Index
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || (s.bind != nil && s.ifindex == ifindex) {
		return false
	}
	if s.bind != nil {
		logf("Uplink %v is down: interface %v is gone", s.ID, s.Interface)
		s.setLocked(nil, nil)
	}
	if s.openLocked(common) != nil {
		return false
	}
	logf("Uplink %v is up", s.ID)
	return true
}

// localAddrs returns the addresses this uplink may send from. Only changes matter.
func (s *uplinkSocket) localAddrs() string {
	if s.Bind.IsValid() {
		return ""
	}
	return fmt.Sprint(s.addrs())
}

func (s *uplinkSocket) addrs() (list []netip.Addr) {
	var addrs []net.Addr
	if s.Interface == "" {
		addrs, _ = net.InterfaceAddrs()
	} else if iface, err := net.InterfaceByName(s.Interface); err == nil {
		addrs, _ = iface.Addrs()
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && (n.IP.To4() == nil) == s.ID.IsIPv6() && !n.IP.IsLinkLocalUnicast() {
			if addr, ok := netip.AddrFromSlice(n.IP); ok {
				list = append(list, addr.Unmap())
			}
		}
	}
	slices.SortFunc(list, netip.Addr.Compare)
	return
}

// FixedAddrs returns the local addresses of an uplink which is bound to an address or an interface.
// For other uplinks the system chooses the address, so it returns nil.
func (b *MultiBind) FixedAddrs(id UplinkID) []netip.Addr {
	s := b.byID[id]
	if s.Bind.IsValid() {
		return []netip.Addr{s.Bind}
	}
	if s.Interface == "" {
		return nil
	}
	return s.addrs()
}
