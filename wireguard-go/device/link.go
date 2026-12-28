/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tai64n"
)

// This file is an EtherGuard addition.
//
// EtherGuard keeps one WireGuard session per link, where a link is a pair of uplinks (ISPs) of two
// nodes. A Peer of this package is therefore one link, and several of them share a public key.
//
// The handshake initiation carries both uplink IDs in the three reserved bytes of the message type.
// They are mixed into the handshake hash, so an initiation can't be replayed on another link.
// Transport messages need no tag: the receiver index already identifies the session, thus the link.
// Addresses play no role in identifying a link, they may change at any time.

// LinkKey identifies a Peer. Local and Remote are the uplink IDs of this node and the other one.
type LinkKey struct {
	PublicKey     NoisePublicKey
	Local, Remote uint8
}

// LinkHandler replaces the TUN device and the allowed IPs.
type LinkHandler interface {
	// Receive gets the decrypted packets of one link, in order. The packets are bufs[i][offset:].
	// The buffers are only valid until Receive returns. It must not remove any link.
	Receive(link *Peer, bufs [][]byte, offset int)
	// KnownPeer reports whether AcceptLink may accept links from this public key.
	KnownPeer(pk NoisePublicKey) bool
	// AcceptLink is called when a known peer starts a handshake on a link which doesn't exist here.
	// The initiation is already authenticated. It returns true after creating the link.
	AcceptLink(key LinkKey) bool
}

// SetLinkHandler must be called before the device is brought up.
func (device *Device) SetLinkHandler(h LinkHandler) { device.links = h }

// NewLink adds a link. owner is returned by Owner. The link isn't started.
func (device *Device) NewLink(key LinkKey, owner any) (*Peer, error) {
	return device.newPeer(key, owner)
}

// RemoveLink stops and removes a link. It must not be called from LinkHandler.Receive.
func (device *Device) RemoveLink(link *Peer) {
	device.peers.Lock()
	if device.peers.keyMap[link.link] == link {
		delete(device.peers.keyMap, link.link)
	}
	device.peers.Unlock()
	// Without the lock: Stop waits for the receiver, which may be waiting for the lock.
	link.Stop()
}

func (device *Device) lookupLink(key LinkKey) *Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()
	return device.peers.keyMap[key]
}

// IsUp reports whether the device is up.
func (device *Device) IsUp() bool { return device.isUp() }

func (peer *Peer) Link() LinkKey { return peer.link }
func (peer *Peer) Owner() any    { return peer.owner }

func (peer *Peer) SetPresharedKey(psk NoisePresharedKey) {
	peer.handshake.mutex.Lock()
	peer.handshake.presharedKey = psk
	peer.handshake.mutex.Unlock()
}

func (peer *Peer) SetPersistentKeepalive(seconds uint16) {
	peer.persistentKeepaliveInterval.Store(uint32(seconds))
}

func (peer *Peer) SetEndpoint(ep conn.Endpoint) {
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	peer.endpoint.clearSrcOnTx = false
	peer.endpoint.val = ep
}

func (peer *Peer) Endpoint() conn.Endpoint {
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	return peer.endpoint.val
}

// ClearEndpointSrc forgets the local address which was used to reach the endpoint.
func (peer *Peer) ClearEndpointSrc() { peer.markEndpointSrcForClearing() }

// LastReceived returns when the last authenticated transport packet arrived.
func (peer *Peer) LastReceived() time.Time {
	if ns := peer.lastReceivedNano.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// Established reports whether packets sent now are encrypted with a valid session, and the other
// side doesn't leave repeated handshake attempts unanswered.
func (peer *Peer) Established() bool {
	keypair := peer.keypairs.Current()
	return keypair != nil && keypair.sendNonce.Load() < RejectAfterMessages &&
		time.Since(keypair.created) < RejectAfterTime && peer.timers.handshakeAttempts.Load() < 2
}

// Buffer returns the whole buffer. A packet to send starts at MessageTransportOffsetContent and
// must not be longer than MaxContentSize.
func (elem *QueueOutboundElement) Buffer() []byte { return elem.buffer[:] }

// SendElement sends the n bytes at MessageTransportOffsetContent. It takes ownership of elem.
func (peer *Peer) SendElement(elem *QueueOutboundElement, n int) {
	if !peer.isRunning.Load() {
		peer.device.DropElement(elem)
		return
	}
	elem.packet = elem.buffer[MessageTransportOffsetContent : MessageTransportOffsetContent+n]
	container := peer.device.GetOutboundElementsContainer()
	container.elems = append(container.elems, elem)
	peer.StagePackets(container)
	peer.SendStagedPackets()
}

// DropElement releases an element which isn't sent.
func (device *Device) DropElement(elem *QueueOutboundElement) {
	device.PutMessageBuffer(elem.buffer)
	device.PutOutboundElement(elem)
}

// uplinkMismatch reports whether a packet of this link was received by the socket of another uplink.
// That happens after two uplinks swap their addresses, until the other side learns the new ones.
func uplinkMismatch(ep conn.Endpoint, local uint8) bool {
	u, ok := ep.(interface{ Uplink() uint8 })
	return ok && u.Uplink() != local
}

func initiationType(key LinkKey) uint32 {
	return MessageInitiationType | uint32(key.Local)<<8 | uint32(key.Remote)<<16
}

// tags returns the uplink IDs in the message type, as (sender, receiver).
func (msg *MessageInitiation) tags() (uint8, uint8) {
	return uint8(msg.Type >> 8), uint8(msg.Type >> 16)
}

// initialHash is InitialHash bound to the uplinks of the initiator and the responder.
func initialHash(initiator, responder uint8) (hash [blake2s.Size]byte) {
	mixHash(&hash, &InitialHash, []byte{initiator, responder})
	return
}

// acceptLink creates the link of an initiation if it comes from a known peer.
// Afterwards the initiation has to be consumed as usual.
func (device *Device) acceptLink(msg *MessageInitiation) bool {
	if device.links == nil {
		return false
	}
	pk, ok := device.authenticateInitiation(msg)
	if !ok {
		return false
	}
	sender, receiver := msg.tags()
	return device.links.AcceptLink(LinkKey{PublicKey: pk, Local: receiver, Remote: sender})
}

// authenticateInitiation is the part of ConsumeMessageInitiation which proves that the sender owns
// its static key. It returns false if the link already exists, so that it doesn't repeat the work.
func (device *Device) authenticateInitiation(msg *MessageInitiation) (pk NoisePublicKey, ok bool) {
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	sender, receiver := msg.tags()
	hash := initialHash(sender, receiver)
	var chainKey [blake2s.Size]byte
	var key [chacha20poly1305.KeySize]byte
	mixHash(&hash, &hash, device.staticIdentity.publicKey[:])
	mixHash(&hash, &hash, msg.Ephemeral[:])
	mixKey(&chainKey, &InitialChainKey, msg.Ephemeral[:])

	ss, err := device.staticIdentity.privateKey.sharedSecret(msg.Ephemeral)
	if err != nil {
		return pk, false
	}
	KDF2(&chainKey, &key, chainKey[:], ss[:])
	aead, _ := chacha20poly1305.New(key[:])
	if _, err = aead.Open(pk[:0], ZeroNonce[:], msg.Static[:], hash[:]); err != nil {
		return pk, false
	}
	if device.lookupLink(LinkKey{pk, receiver, sender}) != nil || !device.links.KnownPeer(pk) {
		return pk, false
	}
	mixHash(&hash, &hash, msg.Static[:])

	ss, err = device.staticIdentity.privateKey.sharedSecret(pk)
	if err != nil {
		return pk, false
	}
	KDF2(&chainKey, &key, chainKey[:], ss[:])
	aead, _ = chacha20poly1305.New(key[:])
	var timestamp tai64n.Timestamp
	_, err = aead.Open(timestamp[:0], ZeroNonce[:], msg.Timestamp[:], hash[:])
	return pk, err == nil
}
