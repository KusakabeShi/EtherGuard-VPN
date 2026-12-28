/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	wg "golang.zx2c4.com/wireguard/device"

	"github.com/KusakabeSi/EtherGuard-VPN/control"
	"github.com/KusakabeSi/EtherGuard-VPN/linkstate"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
)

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
	header, _ := path.NewEgHeader(packet[:path.EgHeaderLen])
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
		header, _ = path.NewEgHeader(packet[:path.EgHeaderLen])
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

	switch packet_type {
	case path.LinkState, path.Control: // never forwarded
		// Control messages may have a wrong NodeID, the supernode has to tell the edge about it.
		if packet_type == path.LinkState && (src_nodeID != peer.ID || dst_nodeID != device.ID || device.mesh == nil) {
			device.log.Errorf("received unexpected %v packet S:%v D:%v From:%v IP:%v", packet_type.ToString(), src_nodeID.ToString(), dst_nodeID.ToString(), peer.ID.ToString(), link.dst())
			return false
		}
		if device.LogLevel.LogControl {
			fmt.Printf("Control: Recv %v S:%v D:%v TTL:%v From:%v IP:%v Link:%v\n", describe(packet_type, body), src_nodeID.ToString(), dst_nodeID.ToString(), ttl, peer.ID.ToString(), link.dst(), link)
		}
		var err error
		if packet_type == path.LinkState {
			err = device.mesh.receive(peer, body)
		} else {
			err = device.receiveControl(link, body)
		}
		if err != nil {
			device.log.Errorf("%v from %v: %v", packet_type.ToString(), peer.ID.ToString(), err)
		}
		return false
	}
	if device.IsSuperNode || peer.ID == mtypes.NodeID_SuperNode {
		device.log.Errorf("received unsupported packet type %v S:%v D:%v From:%v IP:%v", packet_type.ToString(), src_nodeID.ToString(), dst_nodeID.ToString(), peer.ID.ToString(), link.dst())
		return false
	}

	device.forward(link, src_nodeID, dst_nodeID, packet_type, ttl, packet)
	if dst_nodeID != device.ID && dst_nodeID != mtypes.NodeID_Broadcast && dst_nodeID != mtypes.NodeID_Spread {
		return false
	}
	if device.mesh != nil && !device.mesh.accepts(src_nodeID) {
		return false
	}
	return device.receiveFrame(link, src_nodeID, dst_nodeID, ttl, buf, offset+path.EgHeaderLen)
}

// receiveControl processes a message from a supernode, or from an edge if this is the supernode.
func (device *Device) receiveControl(link *Link, msg []byte) error {
	reply := func(msg []byte) { link.peer.sendControl(link, msg) }
	if device.IsSuperNode {
		return device.controlHandler(link.peer, msg, reply)
	}
	if device.mesh == nil || device.mesh.super == nil || link.peer.ID != mtypes.NodeID_SuperNode {
		return errors.New("not from a supernode")
	}
	return device.mesh.super.receive(link.peer, msg, reply)
}

// describe returns the content of a control message for the log.
func describe(usage path.Usage, body []byte) string {
	switch usage {
	case path.LinkState:
		return linkstate.Describe(body)
	case path.Control:
		return control.Describe(body)
	}
	return usage.ToString()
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
