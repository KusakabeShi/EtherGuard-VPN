/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	wg "golang.zx2c4.com/wireguard/device"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
)

// DefaultMTU fits into PPPoE with IPv6 outside:
// 1492 - IPv6 40 - UDP 8 - WireGuard 32 - EgHeader 6 - Ethernet 14 - 8 reserved for a sequence number
const DefaultMTU = 1384

const ethernetHeaderLen = 14

// Device is an EtherGuard node. The sessions with other nodes are kept by wireguard-go.
type Device struct {
	wg   *wg.Device
	bind *conn.MultiBind

	isClosed  atomic.Bool
	publicKey NoisePublicKey

	peers struct {
		sync.RWMutex
		keyMap    map[NoisePublicKey]*Peer
		IDMap     map[mtypes.Vertex]*Peer
		SuperPeer map[NoisePublicKey]*Peer
	}

	EdgeConfigPath string
	EdgeConfig     *mtypes.EdgeConfig // empty for a supernode

	IsSuperNode    bool
	ID             mtypes.Vertex
	graph          *path.IG
	l2fib          sync.Map // tap.MacAddress -> IdAndTime
	LogLevel       mtypes.LoggerInfo
	mesh           *mesh                      // only edges, nil in static mode
	controlHandler ControlHandler             // only supernodes
	outerAddrs     atomic.Pointer[outerAddrs] // see isOuter

	peerAliveTimeout atomic.Int64 // time.Duration
	resetInterval    time.Duration

	linkSettings linkSettings
	Version      string

	tap    tap.Device
	closed chan int
	log    *Logger
}

// ControlHandler processes a message of an edge. msg is only valid until it returns. reply uses the
// link the message came from. It runs concurrently, and must not remove peers.
type ControlHandler func(peer *Peer, msg []byte, reply func(msg []byte)) error

type IdAndTime struct {
	ID   mtypes.Vertex
	Time time.Time
}

// NewEdge returns a node which forwards the frames of tapDevice.
func NewEdge(tapDevice tap.Device, bind *conn.MultiBind, logger *Logger, graph *path.IG, configPath string, config *mtypes.EdgeConfig, version string) (*Device, error) {
	device := &Device{
		ID: config.NodeID, tap: tapDevice, bind: bind, log: logger, graph: graph, Version: version,
		EdgeConfigPath: configPath, EdgeConfig: config, LogLevel: config.LogLevel,
		resetInterval: mtypes.S2TD(config.ResetEndPointInterval),
	}
	device.SetAliveTimeout(mtypes.S2TD(config.DynamicRoute.PeerAliveTimeout))
	return device, device.open(&config.LinkSelect)
}

// NewSuper returns a supernode. It has no interface and only exchanges control messages.
func NewSuper(bind *conn.MultiBind, logger *Logger, config *mtypes.SuperConfig, handler ControlHandler) (*Device, error) {
	dummy, err := tap.CreateDummyTAP()
	if err != nil {
		return nil, err
	}
	device := &Device{
		ID: mtypes.NodeID_SuperNode, IsSuperNode: true, tap: dummy, bind: bind, log: logger,
		EdgeConfig: &mtypes.EdgeConfig{}, LogLevel: config.LogLevel, controlHandler: handler,
		resetInterval: mtypes.S2TD(config.ResetEndPointInterval),
	}
	device.SetAliveTimeout(mtypes.S2TD(config.PeerAliveTimeout))
	return device, device.open(&config.LinkSelect)
}

func (device *Device) open(selectInfo *mtypes.LinkSelectInfo) (err error) {
	device.closed = make(chan int)
	device.peers.keyMap = make(map[NoisePublicKey]*Peer)
	device.peers.IDMap = make(map[mtypes.Vertex]*Peer)
	device.peers.SuperPeer = make(map[NoisePublicKey]*Peer)
	if device.linkSettings, err = newLinkSettings(selectInfo); err != nil {
		return fmt.Errorf("LinkSelect: %w", err)
	}
	mtu, err := device.tap.MTU()
	if err != nil || mtu <= 0 {
		mtu = DefaultMTU
	}
	device.bind.Logf = device.log.Errorf
	device.bind.OnChange = device.uplinkChanged
	device.wg = wg.NewDevice(newNoTUN(mtu+ethernetHeaderLen+path.EgHeaderLen), device.bind, device.log)
	device.wg.SetLinkHandler(device)

	go device.routineReadFromTAP()
	go device.routineTAPEvents()
	go device.routineProbeLinks()
	return nil
}

// Start starts the background loops, after all peers were added.
func (device *Device) Start() {
	if device.LogLevel.LogInternal {
		fmt.Printf("Internal: initialized, start background loops\n")
	}
	go device.routineResetEndpoints(device.resetInterval)
	if device.IsSuperNode {
		return
	}
	if device.mesh != nil {
		go device.mesh.run()
	}
	go device.routineSaveEndpoints()
	go device.routineClearL2FIB()
}

func (device *Device) aliveTimeout() time.Duration {
	return time.Duration(device.peerAliveTimeout.Load())
}

// SetAliveTimeout sets how long a silent peer is considered alive.
func (device *Device) SetAliveTimeout(d time.Duration) { device.peerAliveTimeout.Store(int64(d)) }

// exit makes Wait return this code.
func (device *Device) exit(code int) {
	go func() { device.closed <- code }()
}

// SetPrivateKey must be called before adding peers.
func (device *Device) SetPrivateKey(sk NoisePrivateKey) error {
	device.publicKey = sk.PublicKey()
	if route := &device.EdgeConfig.DynamicRoute; route.P2P.UseP2P || route.SuperNode.UseSuperNode {
		var err error
		if device.mesh, err = newMesh(device, sk); err != nil {
			return err
		}
	}
	return device.wg.SetPrivateKey(wg.NoisePrivateKey(sk))
}

func (device *Device) Close() {
	if device.isClosed.Swap(true) {
		return
	}
	device.log.Verbosef("Device closing")
	device.tap.Close()
	device.wg.Close()
}

// IsOpen reports whether Close was not called yet.
func (device *Device) IsOpen() bool { return !device.isClosed.Load() }

// Wait returns a channel which receives an exit code when the node should stop.
func (device *Device) Wait() chan int {
	return device.closed
}

func (device *Device) routineTAPEvents() {
	for event := range device.tap.Events() {
		if event&tap.EventUp != 0 {
			device.log.Verbosef("Interface up requested")
			if err := device.wg.Up(); err != nil && !device.isClosed.Load() {
				device.log.Errorf("Failed to open the uplinks: %v", err)
				errno := syscall.Errno(1)
				errors.As(err, &errno)
				device.closed <- int(errno)
				return
			}
		}
		if event&tap.EventDown != 0 {
			device.log.Verbosef("Interface down requested")
			device.wg.Down()
		}
	}
}

// uplinkChanged tells all peers that this uplink may have a new address. They learn it from the
// next packet, so send one now.
func (device *Device) uplinkChanged(uplink conn.UplinkID) {
	device.log.Verbosef("Address of uplink %v changed", uplink)
	for _, peer := range device.allPeers() {
		for _, link := range peer.getLinks() {
			if link.Local == uplink && link.wg.Endpoint() != nil {
				link.wg.ClearEndpointSrc()
				link.wg.SendKeepalive()
			}
		}
	}
}

func (device *Device) LookupPeer(pk NoisePublicKey) *Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()
	return device.peers.keyMap[pk]
}

func (device *Device) lookupPeerByID(id mtypes.Vertex) *Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()
	return device.peers.IDMap[id]
}

// edgePeers returns a snapshot of all peers except supernodes.
func (device *Device) edgePeers() []*Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()
	peers := make([]*Peer, 0, len(device.peers.IDMap))
	for _, peer := range device.peers.IDMap {
		peers = append(peers, peer)
	}
	return peers
}

// superPeers returns a snapshot of all supernodes.
func (device *Device) superPeers() []*Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()
	peers := make([]*Peer, 0, len(device.peers.SuperPeer))
	for _, peer := range device.peers.SuperPeer {
		peers = append(peers, peer)
	}
	return peers
}

// allPeers returns a snapshot of all peers, including supernodes.
func (device *Device) allPeers() []*Peer {
	return append(device.edgePeers(), device.superPeers()...)
}

func (device *Device) NewPeer(pk NoisePublicKey, id mtypes.Vertex, isSuper bool, PersistentKeepalive uint32) (*Peer, error) {
	if !isSuper && id >= mtypes.NodeID_Special {
		return nil, fmt.Errorf("ID %v is a special NodeID", uint32(id))
	}
	if isSuper && id != mtypes.NodeID_SuperNode {
		return nil, fmt.Errorf("ID %v is not a supernode NodeID", uint32(id))
	}
	if device.isClosed.Load() {
		return nil, errors.New("device closed")
	}
	if pk == device.publicKey {
		return nil, errors.New("the peer has the public key of this node")
	}

	device.peers.Lock()
	defer device.peers.Unlock()
	if oldpeer, ok := device.peers.keyMap[pk]; ok {
		if oldpeer.ID != id {
			oldpeer = nil
		}
		return oldpeer, fmt.Errorf("adding existing peer pubkey: %v", pk.ToString())
	}
	if _, ok := device.peers.IDMap[id]; ok {
		return nil, fmt.Errorf("adding existing peer id: %v", id)
	}
	if device.LogLevel.LogInternal {
		fmt.Println("Internal: Create peer with ID : " + id.ToString() + " and PubKey:" + pk.ToString())
	}
	peer := newPeer(device, pk, id, PersistentKeepalive)
	device.peers.keyMap[pk] = peer
	if isSuper {
		device.peers.SuperPeer[pk] = peer
	} else {
		device.peers.IDMap[id] = peer
	}
	return peer, nil
}

func (device *Device) removePeer(peer *Peer) {
	device.peers.Lock()
	delete(device.peers.keyMap, peer.PublicKey)
	delete(device.peers.SuperPeer, peer.PublicKey)
	if device.peers.IDMap[peer.ID] == peer {
		delete(device.peers.IDMap, peer.ID)
	}
	device.peers.Unlock()
	peer.stop()
}

func (device *Device) RemovePeer(pk NoisePublicKey) {
	if peer := device.LookupPeer(pk); peer != nil {
		device.removePeer(peer)
	}
}
