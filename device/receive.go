/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	wg "golang.zx2c4.com/wireguard/device"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
)

type controlMsg struct {
	usage path.Usage
	peer  *Peer
	body  []byte
}

// Receive implements wg.LinkHandler. It runs concurrently for different links.
func (device *Device) Receive(w *wg.Peer, bufs [][]byte, offset int) {
	link := w.Owner().(*Link)
	written := false
	for _, buf := range bufs {
		written = device.receivePacket(link, buf, offset) || written
	}
	if written {
		if err := device.tap.Flush(); err != nil {
			device.log.Errorf("Unable to flush packets: %v", err)
		}
	}
}

// receivePacket processes and forwards the packet buf[offset:].
// It returns true if it was written to the TAP device.
func (device *Device) receivePacket(link *Link, buf []byte, offset int) (written bool) {
	peer := link.peer
	packet := buf[offset:]
	if len(packet) <= path.EgHeaderLen {
		device.log.Errorf("Invalid EgHeader from peer %v", peer.ID.ToString())
		return false
	}
	header, _ := path.NewEgHeader(packet[:path.EgHeaderLen], device.EdgeConfig.Interface.MTU)
	if usage := header.GetType(); usage&path.SequenceFlag != 0 {
		if len(packet) <= path.EgHeaderLen+sequenceLen {
			device.log.Errorf("Invalid sequence number from peer %v", peer.ID.ToString())
			return false
		}
		if !peer.duplicates.isNew(binary.BigEndian.Uint64(packet[path.EgHeaderLen:])) {
			return false
		}
		header.SetType(usage &^ path.SequenceFlag)
		copy(packet[sequenceLen:], packet[:path.EgHeaderLen])
		offset += sequenceLen
		packet = buf[offset:]
		header, _ = path.NewEgHeader(packet[:path.EgHeaderLen], device.EdgeConfig.Interface.MTU)
	}
	src_nodeID, dst_nodeID := header.GetSrc(), header.GetDst()
	packet_type, ttl := header.GetType(), header.GetTTL()
	body := packet[path.EgHeaderLen:]
	if !packet_type.IsValid_EgType() {
		if device.LogLevel.LogTransit {
			fmt.Printf("Transit: Invalid packet usage:%v ttl:%v, content %v PL:%v S:%v D:%v From:%v IP:%v\n", packet_type.ToString(), ttl, base64.StdEncoding.EncodeToString(packet), len(packet), src_nodeID.ToString(), dst_nodeID.ToString(), peer.ID.ToString(), link.dst())
		}
		return false
	}

	if packet_type == path.LinkProbe {
		device.receiveProbe(link, body)
		return false
	}

	for_me := dst_nodeID == device.ID || dst_nodeID == mtypes.NodeID_Broadcast || dst_nodeID == mtypes.NodeID_Spread
	should_process := false
	switch {
	case device.IsSuperNode:
		if !packet_type.IsControl_Edge2Super() || dst_nodeID != mtypes.NodeID_SuperNode {
			device.log.Errorf("received unsupported packet type %v S:%v D:%v From:%v IP:%v", packet_type.ToString(), src_nodeID.ToString(), dst_nodeID.ToString(), peer.ID.ToString(), link.dst())
			return false
		}
		should_process = true
	case packet_type.IsControl_Super2Edge():
		if peer.ID != mtypes.NodeID_SuperNode {
			device.log.Errorf("received %v packet from non supernode S:%v From:%v IP:%v", packet_type.ToString(), src_nodeID.ToString(), peer.ID.ToString(), link.dst())
			return false
		}
		should_process = dst_nodeID == device.ID || dst_nodeID == mtypes.NodeID_SuperNode
	case packet_type == path.LinkState:
		if src_nodeID != peer.ID || dst_nodeID != device.ID {
			device.log.Errorf("received forwarded %v packet S:%v D:%v From:%v IP:%v", packet_type.ToString(), src_nodeID.ToString(), dst_nodeID.ToString(), peer.ID.ToString(), link.dst())
			return false
		}
		should_process = true
	case packet_type.IsControl_Edge2Edge():
		should_process = for_me
	}

	if !device.IsSuperNode {
		device.forward(link, src_nodeID, dst_nodeID, packet_type, ttl, packet)
	}

	if should_process {
		if device.LogLevel.LogControl {
			fmt.Printf("Control: Recv %v S:%v D:%v TTL:%v From:%v IP:%v Link:%v\n", device.sprint_received(packet_type, body), src_nodeID.ToString(), dst_nodeID.ToString(), ttl, peer.ID.ToString(), link.dst(), link)
		}
		device.processControl(controlMsg{packet_type, peer, body})
	}
	if packet_type.IsNormal() && for_me && !device.IsSuperNode {
		if device.p2p != nil && !device.p2p.accepts(src_nodeID) {
			return false
		}
		return device.receiveFrame(link, src_nodeID, dst_nodeID, ttl, buf, offset+path.EgHeaderLen)
	}
	return false
}

// forward sends a packet of another node to its next hops.
func (device *Device) forward(link *Link, src_nodeID, dst_nodeID mtypes.Vertex, usage path.Usage, ttl uint8, packet []byte) {
	switch dst_nodeID {
	case device.ID, mtypes.NodeID_SuperNode, mtypes.NodeID_Spread, mtypes.NodeID_Invalid:
		return
	}
	if ttl == 0 {
		device.log.Verbosef("TTL is 0 %v", dst_nodeID)
		return
	}
	ttl--
	peer := link.peer
	switch dst_nodeID {
	case mtypes.NodeID_Broadcast:
		device.TransitBoardcastPacket(src_nodeID, peer.ID, usage, ttl, packet)
	default:
		peer_out := device.lookupPeerByID(device.graph.Next(device.ID, dst_nodeID))
		if peer_out == nil {
			if device.LogLevel.LogTransit {
				fmt.Printf("Transit: No route to %v,usage:%v ttl:%v, PL:%v S:%v D:%v From:%v IP:%v\n", dst_nodeID.ToString(), usage.ToString(), ttl, len(packet), src_nodeID.ToString(), dst_nodeID.ToString(), peer.ID.ToString(), link.dst())
			}
			return
		}
		if device.LogLevel.LogTransit {
			fmt.Printf("Transit: Transfer From:%v Me:%v To:%v S:%v D:%v TTL:%v\n", peer.ID, device.ID, peer_out.ID, src_nodeID.ToString(), dst_nodeID.ToString(), ttl)
		}
		device.SendPacket(peer_out, usage, ttl, packet)
	}
}

// receiveFrame learns the source of the frame buf[offset:] and writes it to the TAP device.
func (device *Device) receiveFrame(link *Link, src_nodeID, dst_nodeID mtypes.Vertex, ttl uint8, buf []byte, offset int) bool {
	frame := buf[offset:]
	if len(frame) <= minFrameLen {
		device.log.Errorf("Invalid Normal packet: Ethernet packet too small from peer %v", link.peer.ID.ToString())
		return false
	}
	if device.LogLevel.LogNormal {
		fmt.Printf("Normal: Recv Len:%v S:%v D:%v TTL:%v From:%v IP:%v Link:%v:\n", len(frame), src_nodeID.ToString(), dst_nodeID.ToString(), ttl, link.peer.ID.ToString(), link.dst(), link)
		if device.LogLevel.DumpNormal {
			fmt.Println(gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default).Dump())
		}
	}
	device.learnMac(tap.GetSrcMacAddr(frame), src_nodeID)
	if _, err := device.tap.Write(buf, offset); err != nil {
		if !device.isClosed.Load() {
			device.log.Errorf("Failed to write packet to TAP device: %v", err)
		}
		return false
	}
	return true
}

func (device *Device) learnMac(mac tap.MacAddress, id mtypes.Vertex) {
	if tap.IsNotUnicast(mac) {
		return
	}
	now := time.Now()
	val, known := device.l2fib.Load(mac)
	if known {
		if old := val.(IdAndTime); old.ID == id && now.Sub(old.Time) < time.Second {
			return
		} else if old.ID != id && device.LogLevel.LogInternal {
			fmt.Printf("Internal: L2FIB [%v -> %v] updated.\n", mac.String(), id)
		}
	} else if device.LogLevel.LogInternal {
		fmt.Printf("Internal: L2FIB [%v -> %v] added.\n", mac.String(), id)
	}
	device.l2fib.Store(mac, IdAndTime{ID: id, Time: now})
}

// processControl handles a control message. msg.body is only valid until it returns.
func (device *Device) processControl(msg controlMsg) {
	switch msg.usage {
	case path.PingPacket, path.PongPacket, path.LinkState:
		// Waiting in the queue would add to the measured latency.
		device.handleControl(msg)
	default:
		// These may download from the supernode or remove peers, which is not allowed in Receive.
		msg.body = append([]byte(nil), msg.body...)
		select {
		case device.control <- msg:
		default:
			device.log.Errorf("Too many control messages, dropped %v from %v", msg.usage.ToString(), msg.peer.ID.ToString())
		}
	}
}

func (device *Device) routineControl() {
	for msg := range device.control {
		device.handleControl(msg)
	}
}

func (device *Device) handleControl(msg controlMsg) {
	if err := device.process_received(msg.usage, msg.peer, msg.body); err != nil {
		device.log.Errorf("%v from %v: %v", msg.usage.ToString(), msg.peer.ID.ToString(), err)
	}
}
