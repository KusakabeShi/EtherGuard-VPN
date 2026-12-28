package path

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// The header is part of the encrypted payload: dst (2 bytes), src (2 bytes), type (1 byte), TTL (1 byte).
const EgHeaderLen = 6

type EgHeader struct {
	buf []byte
}

type Usage uint8

// SequenceFlag is set in the type of a packet which has a sequence number after the header, because it
// was sent on several links.
const SequenceFlag = 0x80

const (
	InvalidPacket Usage = iota

	NormalPacket

	Register     //Send to server
	ServerUpdate //Comes from server

	PingPacket //Comes from other peer
	PongPacket //Send to server
	LinkState  //P2P mode, never forwarded
	LinkProbe  //Quality of a link, never forwarded
)

func (v Usage) IsValid_EgType() bool {
	if v >= NormalPacket && v <= LinkProbe {
		return true
	}
	return false
}

func (v Usage) ToString() string {
	switch v {
	case NormalPacket:
		return "NormalPacket"
	case Register:
		return "Register"
	case ServerUpdate:
		return "ServerUpdate"
	case PingPacket:
		return "PingPacket"
	case PongPacket:
		return "PongPacket"
	case LinkState:
		return "LinkState"
	case LinkProbe:
		return "LinkProbe"
	default:
		return fmt.Sprintf("Unknown:%d", uint8(v))
	}
}

func (v Usage) IsNormal() bool {
	return v == NormalPacket
}

func (v Usage) IsControl() bool {
	switch v {
	case Register:
		return true
	case ServerUpdate:
		return true
	case PingPacket:
		return true
	case PongPacket:
		return true
	case LinkState, LinkProbe:
		return true
	default:
		return false
	}
}

func (v Usage) IsControl_Super2Edge() bool {
	switch v {
	case ServerUpdate:
		return true
	default:
		return false
	}
}

func (v Usage) IsControl_Edge2Super() bool {
	switch v {
	case Register:
		return true
	case PongPacket:
		return true
	default:
		return false
	}
}

func (v Usage) IsControl_Edge2Edge() bool {
	switch v {
	case PingPacket:
		return true
	case LinkState, LinkProbe:
		return true
	default:
		return false
	}
}

func NewEgHeader(pac []byte, mtu uint16) (e EgHeader, err error) {
	if len(pac) != EgHeaderLen {
		err = errors.New("invalid packet size")
		return
	}
	e.buf = pac
	return
}

func (e EgHeader) GetDst() mtypes.Vertex {
	return mtypes.Vertex(binary.BigEndian.Uint16(e.buf[0:2]))
}
func (e EgHeader) SetDst(node_ID mtypes.Vertex) {
	binary.BigEndian.PutUint16(e.buf[0:2], uint16(node_ID))
}

func (e EgHeader) GetSrc() mtypes.Vertex {
	return mtypes.Vertex(binary.BigEndian.Uint16(e.buf[2:4]))
}
func (e EgHeader) SetSrc(node_ID mtypes.Vertex) {
	binary.BigEndian.PutUint16(e.buf[2:4], uint16(node_ID))
}

func (e EgHeader) GetType() Usage {
	return Usage(e.buf[4])
}
func (e EgHeader) SetType(usage Usage) {
	e.buf[4] = uint8(usage)
}

func (e EgHeader) GetTTL() uint8 {
	return e.buf[5]
}
func (e EgHeader) SetTTL(ttl uint8) {
	e.buf[5] = ttl
}
