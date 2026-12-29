/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	wg "golang.zx2c4.com/wireguard/device"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
)

const minFrameLen = 12 // two MAC addresses, the EtherType follows

// SendPacket sends a packet to the peer over its current link. packet starts with an EgHeader
// containing src and dst. It is copied, so the caller may reuse it.
func (device *Device) SendPacket(peer *Peer, usage path.Usage, ttl uint8, packet []byte) {
	if peer == nil || len(packet) <= path.EgHeaderLen || len(packet)+sequenceLen > wg.MaxContentSize {
		return
	}
	link := peer.pickLink()
	if link == nil {
		return // no endpoint
	}
	if usage == path.NormalPacket {
		if len(packet)-path.EgHeaderLen <= minFrameLen {
			if device.LogLevel.LogNormal {
				fmt.Printf("Normal: Send Len:%v Invalid packet: Ethernet packet too small\n", len(packet)-path.EgHeaderLen)
			}
			return
		}
		peer.hasTraffic()
	}
	if second := peer.second.Load(); second != nil && second != link && second.usable() {
		seq := peer.sequence.next()
		device.sendOn(link, usage, ttl, packet, seq)
		device.sendOn(second, usage, ttl, packet, seq)
		return
	}
	device.sendOn(link, usage, ttl, packet, 0)
}

func (peer *Peer) hasTraffic() {
	if !peer.traffic.Load() { // usually it is set already, don't fight for the cache line
		peer.traffic.Store(true)
	}
}

// sendOn sends a copy of the packet over this link. seq is 0 if it isn't sent on another one.
func (device *Device) sendOn(link *Link, usage path.Usage, ttl uint8, packet []byte, seq uint64) {
	device.logSend(link, usage, ttl, packet)
	elem := device.wg.NewOutboundElement()
	buf := elem.Buffer()[packetOffset:]
	copy(buf, packet[:path.EgHeaderLen])
	header, _ := path.NewEgHeader(buf[:path.EgHeaderLen])
	header.SetTTL(ttl)
	size := path.EgHeaderLen
	if seq != 0 {
		usage |= path.SequenceFlag
		binary.BigEndian.PutUint64(buf[size:], seq)
		size += sequenceLen
	}
	header.SetType(usage)
	size += copy(buf[size:], packet[path.EgHeaderLen:])
	link.send(elem, size)
}

func (device *Device) logSend(link *Link, usage path.Usage, ttl uint8, packet []byte) {
	normal := usage == path.NormalPacket
	if (normal && !device.LogLevel.LogNormal) || (!normal && !device.LogLevel.LogControl) {
		return
	}
	header, _ := path.NewEgHeader(packet[:path.EgHeaderLen])
	src, dst := header.GetSrc(), header.GetDst()
	if !normal {
		fmt.Printf("Control: Send %v S:%v D:%v TTL:%v To:%v IP:%v Link:%v\n", describe(usage, packet[path.EgHeaderLen:]), src.ToString(), dst.ToString(), ttl, link.peer.ID.ToString(), link.dst(), link)
	} else if src == device.ID {
		fmt.Printf("Normal: Send Len:%v S:%v D:%v TTL:%v To:%v IP:%v Link:%v:\n", len(packet)-path.EgHeaderLen, src.ToString(), dst.ToString(), ttl, link.peer.ID.ToString(), link.dst(), link)
		if device.LogLevel.DumpNormal {
			fmt.Println(gopacket.NewPacket(packet[path.EgHeaderLen:], layers.LayerTypeEthernet, gopacket.Default).Dump())
		}
	}
}

// BoardcastPacket sends a packet along the broadcast tree of this node.
func (device *Device) BoardcastPacket(skip_list map[mtypes.Vertex]bool, usage path.Usage, ttl uint8, packet []byte) {
	for node_id, should_send := range device.graph.GetBoardcastList(device.ID) {
		if should_send && !skip_list[node_id] {
			device.SendPacket(device.lookupPeerByID(node_id), usage, ttl, packet)
		}
	}
}

// TransitBoardcastPacket forwards a broadcast of another node along its broadcast tree.
func (device *Device) TransitBoardcastPacket(src_nodeID mtypes.Vertex, in_id mtypes.Vertex, usage path.Usage, ttl uint8, packet []byte) {
	node_boardcast_list, errs := device.graph.GetBoardcastThroughList(device.ID, in_id, src_nodeID)
	if device.LogLevel.LogControl {
		for _, err := range errs {
			fmt.Printf("Internal: Can't boardcast: %v", err)
		}
	}
	for peer_id := range node_boardcast_list {
		peer_out := device.lookupPeerByID(peer_id)
		if device.LogLevel.LogTransit && peer_out != nil {
			fmt.Printf("Transit: Transfer From:%v Me:%v To:%v S:%v D:%v TTL:%v\n", in_id, device.ID, peer_out.ID, src_nodeID.ToString(), peer_out.ID.ToString(), ttl)
		}
		device.SendPacket(peer_out, usage, ttl, packet)
	}
}

// sendControl sends a message of the protocol between edges and supernodes. Without a link, it uses the best one.
func (peer *Peer) sendControl(link *Link, msg []byte) {
	device := peer.device
	buf := make([]byte, path.EgHeaderLen+len(msg))
	header, _ := path.NewEgHeader(buf[:path.EgHeaderLen])
	header.SetSrc(device.ID)
	header.SetDst(peer.ID)
	copy(buf[path.EgHeaderLen:], msg)
	if link != nil {
		device.sendOn(link, path.Control, 0, buf, 0)
	} else {
		device.SendPacket(peer, path.Control, 0, buf)
	}
}

// SendControl sends a message to an edge.
func (peer *Peer) SendControl(msg []byte) { peer.sendControl(nil, msg) }

// routineReadFromTAP sends the frames of the local interface.
func (device *Device) routineReadFromTAP() {
	device.log.Verbosef("Routine: TAP reader - started")
	defer device.log.Verbosef("Routine: TAP reader - stopped")

	var elem *wg.QueueOutboundElement
	for {
		if elem == nil {
			elem = device.wg.NewOutboundElement()
		}
		buf := elem.Buffer()[:packetOffset+wg.MaxContentSize]
		size, err := device.tap.Read(buf, packetOffset+path.EgHeaderLen)
		if err != nil {
			device.wg.DropElement(elem)
			if !device.isClosed.Load() {
				if !errors.Is(err, os.ErrClosed) {
					device.log.Errorf("Failed to read packet from TAP device: %v", err)
				}
				device.Close()
				device.closed <- 0
			}
			return
		}
		if size <= minFrameLen {
			if size > 0 && device.LogLevel.LogNormal {
				fmt.Printf("Normal: Invalid packet: Ethernet packet too small. Len:%v\n", size)
			}
			continue
		}
		if device.isOuter(buf[packetOffset+path.EgHeaderLen : packetOffset+path.EgHeaderLen+size]) {
			continue
		}

		packet := buf[packetOffset : packetOffset+path.EgHeaderLen+size]
		dst_nodeID := mtypes.NodeID_Broadcast
		if dstMacAddr := tap.GetDstMacAddr(packet[path.EgHeaderLen:]); !tap.IsNotUnicast(dstMacAddr) {
			if val, ok := device.l2fib.Load(dstMacAddr); ok {
				dst_nodeID = val.(IdAndTime).ID
			}
		}
		header, _ := path.NewEgHeader(packet[:path.EgHeaderLen])
		header.SetSrc(device.ID)
		header.SetDst(dst_nodeID)
		ttl := device.EdgeConfig.DefaultTTL
		if dst_nodeID == mtypes.NodeID_Broadcast {
			device.BoardcastPacket(nil, path.NormalPacket, ttl, packet)
			continue
		}
		next_id := device.graph.Next(device.ID, dst_nodeID)
		if next_id == mtypes.NodeID_Invalid {
			continue
		}
		peer := device.lookupPeerByID(next_id)
		if peer == nil {
			continue
		}
		if peer.second.Load() != nil {
			device.SendPacket(peer, path.NormalPacket, ttl, packet)
			continue
		}
		link := peer.pickLink()
		if link == nil {
			continue
		}
		peer.hasTraffic()
		device.logSend(link, path.NormalPacket, ttl, packet)
		header.SetType(path.NormalPacket)
		header.SetTTL(ttl)
		link.send(elem, len(packet))
		elem = nil
	}
}
