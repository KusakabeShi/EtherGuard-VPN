/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package linkstate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// This is XEdDSA (https://signal.org/docs/specifications/xeddsa/): Ed25519 signatures made with the
// X25519 keys which nodes already have.

const signatureLen = ed25519.SignatureSize

type signer struct {
	scalar *edwards25519.Scalar
	public ed25519.PublicKey
}

func newSigner(private Key) (*signer, error) {
	k, err := new(edwards25519.Scalar).SetBytesWithClamping(private[:])
	if err != nil {
		return nil, err
	}
	public := new(edwards25519.Point).ScalarBaseMult(k).Bytes()
	if public[31]&0x80 != 0 { // the X25519 key doesn't contain the sign, so it has to be 0
		k.Negate(k)
		public[31] &= 0x7f
	}
	return &signer{k, public}, nil
}

func (s *signer) sign(msg []byte) []byte {
	var random [64]byte
	rand.Read(random[:])
	prefix := [32]byte{0xfe}
	for i := 1; i < len(prefix); i++ {
		prefix[i] = 0xff
	}
	r := hashToScalar(prefix[:], s.scalar.Bytes(), msg, random[:])
	sig := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
	h := hashToScalar(sig, s.public, msg)
	return append(sig, new(edwards25519.Scalar).MultiplyAdd(h, s.scalar, r).Bytes()...)
}

func hashToScalar(parts ...[]byte) *edwards25519.Scalar {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	s, _ := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil)) // fails only for a wrong length
	return s
}

func verify(public Key, msg, sig []byte) bool {
	// y = (u - 1) / (u + 1)
	u, err := new(field.Element).SetBytes(public[:])
	if err != nil {
		return false
	}
	one := new(field.Element).One()
	y := new(field.Element).Subtract(u, one)
	y.Multiply(y, new(field.Element).Invert(new(field.Element).Add(u, one)))
	return ed25519.Verify(y.Bytes(), msg, sig)
}
