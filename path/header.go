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

	LinkState // between edges, never forwarded
	LinkProbe // quality of a link, never forwarded
	Control   // between an edge and a supernode, never forwarded
)

func (v Usage) IsValid_EgType() bool {
	if v >= NormalPacket && v <= Control {
		return true
	}
	return false
}

func (v Usage) ToString() string {
	switch v {
	case NormalPacket:
		return "NormalPacket"
	case LinkState:
		return "LinkState"
	case LinkProbe:
		return "LinkProbe"
	case Control:
		return "Control"
	default:
		return fmt.Sprintf("Unknown:%d", uint8(v))
	}
}

func (v Usage) IsNormal() bool {
	return v == NormalPacket
}

func NewEgHeader(pac []byte) (e EgHeader, err error) {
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
