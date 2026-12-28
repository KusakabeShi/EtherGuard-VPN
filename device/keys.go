/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

type (
	NoisePublicKey    [32]byte
	NoisePrivateKey   [32]byte
	NoisePresharedKey [32]byte
)

func keyToString(key [32]byte) string {
	if key == ([32]byte{}) {
		return ""
	}
	return base64.StdEncoding.EncodeToString(key[:])
}

func (pk NoisePublicKey) ToString() string    { return keyToString(pk) }
func (pk NoisePrivateKey) ToString() string   { return keyToString(pk) }
func (pk NoisePresharedKey) ToString() string { return keyToString(pk) }

func (sk NoisePrivateKey) PublicKey() (pk NoisePublicKey) {
	key, err := ecdh.X25519().NewPrivateKey(sk[:])
	if err != nil {
		panic(err) // only for a wrong length
	}
	copy(pk[:], key.PublicKey().Bytes())
	return
}

func str2Key(k string) (key [32]byte, err error) {
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return
	}
	if len(raw) != len(key) {
		return key, fmt.Errorf("a key has %d bytes, not %d", len(key), len(raw))
	}
	copy(key[:], raw)
	return
}

func Str2PubKey(k string) (NoisePublicKey, error) {
	if k == "" {
		return NoisePublicKey{}, errors.New("empty public key string")
	}
	key, err := str2Key(k)
	return key, err
}

func Str2PriKey(k string) (NoisePrivateKey, error) {
	if k == "" {
		return NoisePrivateKey{}, errors.New("empty private key string")
	}
	key, err := str2Key(k)
	return key, err
}

func Str2PSKey(k string) (NoisePresharedKey, error) {
	if k == "" {
		return NoisePresharedKey{}, nil
	}
	key, err := str2Key(k)
	return key, err
}

func RandomKeyPair() (pri NoisePrivateKey, pub NoisePublicKey) {
	pri = mtypes.ByteSlice2Byte32(mtypes.RandomBytes(32, make([]byte, 32)))
	// Like "wg genkey", so that wg shows the same key.
	pri[0] &= 248
	pri[31] = (pri[31] & 127) | 64
	return pri, pri.PublicKey()
}

func RandomPSK() (pk NoisePresharedKey) {
	return mtypes.ByteSlice2Byte32(mtypes.RandomBytes(32, make([]byte, 32)))
}

type VPair struct {
	s mtypes.Vertex
	d mtypes.Vertex
}
type PSKDB struct {
	db sync.Map
}

func (D *PSKDB) GetPSK(s mtypes.Vertex, d mtypes.Vertex) (psk NoisePresharedKey) {
	if s > d {
		s, d = d, s
	}
	vp := VPair{
		s: s,
		d: d,
	}
	pski, ok := D.db.Load(vp)
	if !ok {
		psk = RandomPSK()
		pski, _ = D.db.LoadOrStore(vp, psk)
		return pski.(NoisePresharedKey)
	}
	return pski.(NoisePresharedKey)
}

func (D *PSKDB) DelNode(n mtypes.Vertex) {
	D.db.Range(func(key, value any) bool {
		vp := key.(VPair)
		if vp.s == n || vp.d == n {
			D.db.Delete(vp)
		}
		return true
	})
}
