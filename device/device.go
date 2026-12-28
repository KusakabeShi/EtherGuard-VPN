/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/base64"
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

	state_hashes mtypes.StateHash

	event_tryendpoint chan struct{}
	control           chan controlMsg

	EdgeConfigPath  string
	EdgeConfig      *mtypes.EdgeConfig
	SuperConfigPath string
	SuperConfig     *mtypes.SuperConfig

	Chan_server_register    chan mtypes.RegisterMsg
	Chan_server_pong        chan mtypes.PongMsg
	Chan_Device_Initialized chan struct{}
	Chan_SendPingStart      chan struct{}
	Chan_SendRegisterStart  chan struct{}
	Chan_HttpPostStart      chan struct{}

	IsSuperNode bool
	ID          mtypes.Vertex
	graph       *path.IG
	l2fib       sync.Map // tap.MacAddress -> IdAndTime
	LogLevel    mtypes.LoggerInfo
	p2p         *p2p // nil if it is not enabled

	linkSettings linkSettings
	Version      string

	HttpPostCount uint64
	JWTSecret     mtypes.JWTSecret

	tap    tap.Device
	closed chan int
	log    *Logger
}

type IdAndTime struct {
	ID   mtypes.Vertex
	Time time.Time
}

func NewDevice(tapDevice tap.Device, id mtypes.Vertex, bind *conn.MultiBind, logger *Logger, graph *path.IG, IsSuperNode bool, configpath string, econfig *mtypes.EdgeConfig, sconfig *mtypes.SuperConfig, superevents *mtypes.SUPER_Events, version string) (*Device, error) {
	device := new(Device)
	device.closed = make(chan int)
	device.log = logger
	device.bind = bind
	device.tap = tapDevice
	device.peers.keyMap = make(map[NoisePublicKey]*Peer)
	device.peers.IDMap = make(map[mtypes.Vertex]*Peer)
	device.peers.SuperPeer = make(map[NoisePublicKey]*Peer)
	device.IsSuperNode = IsSuperNode
	device.ID = id
	device.graph = graph
	device.Version = version
	device.JWTSecret = mtypes.ByteSlice2Byte32(mtypes.RandomBytes(32, []byte(fmt.Sprintf("%v", time.Now()))))

	device.state_hashes.NhTable.Store("")
	device.state_hashes.Peer.Store("")
	device.state_hashes.SuperParam.Store("")

	device.Chan_Device_Initialized = make(chan struct{}, 1<<5)
	device.control = make(chan controlMsg, 1<<10)
	if IsSuperNode {
		device.SuperConfigPath = configpath
		device.SuperConfig = sconfig
		device.EdgeConfig = &mtypes.EdgeConfig{}
		device.EdgeConfig.Interface.MTU = DefaultMTU
		device.EdgeConfig.DynamicRoute.PeerAliveTimeout = device.SuperConfig.PeerAliveTimeout
		device.Chan_server_pong = superevents.Event_server_pong
		device.Chan_server_register = superevents.Event_server_register
		device.LogLevel = sconfig.LogLevel
	} else {
		device.EdgeConfigPath = configpath
		device.EdgeConfig = econfig
		device.SuperConfig = &mtypes.SuperConfig{}
		device.event_tryendpoint = make(chan struct{}, 1<<6)
		device.Chan_SendPingStart = make(chan struct{}, 1<<5)
		device.Chan_SendRegisterStart = make(chan struct{}, 1<<5)
		device.Chan_HttpPostStart = make(chan struct{}, 1<<5)
		device.LogLevel = econfig.LogLevel
		device.SuperConfig.DampingFilterRadius = device.EdgeConfig.DynamicRoute.DampingFilterRadius
	}
	var err error
	if device.linkSettings, err = newLinkSettings(&device.EdgeConfig.LinkSelect); err != nil {
		return nil, fmt.Errorf("LinkSelect: %w", err)
	}

	mtu, err := tapDevice.MTU()
	if err != nil || mtu <= 0 {
		mtu = DefaultMTU
	}
	bind.Logf = logger.Errorf
	bind.OnChange = device.uplinkChanged
	device.wg = wg.NewDevice(newNoTUN(mtu+ethernetHeaderLen+path.EgHeaderLen), bind, logger)
	device.wg.SetLinkHandler(device)

	go device.routineControl()
	go func() {
		<-device.Chan_Device_Initialized
		if device.LogLevel.LogInternal {
			fmt.Printf("Internal: initialized, start background loops\n")
		}
		if IsSuperNode {
			go device.RoutineResetEndpoint()
		} else {
			go device.RoutineTryReceivedEndpoint()
			go device.RoutineDetectOfflineAndTryNextEndpoint()
			go device.RoutineRegister(device.Chan_SendRegisterStart)
			go device.RoutineSendPing(device.Chan_SendPingStart)
			if device.p2p != nil {
				go device.p2p.run()
			}
			go device.RoutineSaveEndpoints()
			go device.RoutineResetEndpoint()
			go device.RoutineClearL2FIB()
			go device.RoutinePostPeerInfo(device.Chan_HttpPostStart)
		}
	}()
	go device.routineReadFromTAP()
	go device.routineTAPEvents()
	go device.routineProbeLinks()
	return device, nil
}

// SetPrivateKey must be called before adding peers.
func (device *Device) SetPrivateKey(sk NoisePrivateKey) error {
	device.publicKey = sk.PublicKey()
	if !device.IsSuperNode && device.EdgeConfig.DynamicRoute.P2P.UseP2P {
		var err error
		if device.p2p, err = newP2P(device, sk); err != nil {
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

func (device *Device) LookupPeerByStr(pks string) *Peer {
	var pk NoisePublicKey
	sk_slice, _ := base64.StdEncoding.DecodeString(pks)
	copy(pk[:], sk_slice)
	return device.LookupPeer(pk)
}

func (device *Device) lookupPeerByID(id mtypes.Vertex) *Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()
	return device.peers.IDMap[id]
}

func (device *Device) GetConnurl(v mtypes.Vertex) string {
	peer := device.lookupPeerByID(v)
	if peer == nil {
		return ""
	}
	return peer.GetEndpointDstStr()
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

func (device *Device) RemovePeerByID(id mtypes.Vertex) {
	if peer := device.lookupPeerByID(id); peer != nil {
		device.removePeer(peer)
	}
}

func (device *Device) RemovePeer(pk NoisePublicKey) {
	if peer := device.LookupPeer(pk); peer != nil {
		device.removePeer(peer)
	}
}
