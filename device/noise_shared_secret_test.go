package device

import "testing"

func TestSharedSecret(t *testing.T) {
	sk1, pk1 := RandomKeyPair()
	sk2, pk2 := RandomKeyPair()
	s1, s2 := sk1.sharedSecret(pk2), sk2.sharedSecret(pk1)
	if s1 != s2 || isZero(s1[:]) {
		t.Fatalf("shared secrets don't match: %x %x", s1, s2)
	}
	// Low order point: callers rely on an all-zero result to reject the handshake.
	if s := sk1.sharedSecret(NoisePublicKey{}); !isZero(s[:]) {
		t.Fatalf("low order point returned a non-zero secret: %x", s)
	}
}
