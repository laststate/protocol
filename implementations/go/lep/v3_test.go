// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package lep

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mlkem"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"os"
	"strings"
	"testing"
)

func v3TestKeys(t *testing.T) *V3Keys {
	t.Helper()
	keys, err := V3KeysFromSeeds(
		bytesRepeat(0x11, V3X25519PrivateSize),
		bytesRepeat(0x22, V3KEMSeedSize),
		bytesRepeat(0x33, ed25519.SeedSize),
		bytesRepeat(0x44, 32),
	)
	if err != nil {
		t.Fatal(err)
	}
	keys.KeyID = 7
	return keys
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func v3Plain(t *testing.T) []byte {
	t.Helper()
	raw, err := Encode(Envelope{Version: Version3, Type: 2, Sequence: 7, EventID: 9}, []byte{0x01, 0x00, 0x02, 0x00, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestV3RoundTrip(t *testing.T) {
	keys := v3TestKeys(t)
	plain := v3Plain(t)
	sealed, err := SealV3(plain, keys, bytesRepeat(0x55, V3NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	if sealed[4] != Version3 || sealed[7] != FlagAuthenticated|FlagEncrypted|FlagAEAD|FlagHybrid {
		t.Fatalf("unexpected header version/flags: %d %02x", sealed[4], sealed[7])
	}
	opened, err := OpenV3(sealed, keys)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatalf("round trip mismatch: %x != %x", opened, plain)
	}
}

func TestV3RejectsLegacyKeyConfusion(t *testing.T) {
	keys := v3TestKeys(t)
	sealed, err := SealV3(v3Plain(t), keys, bytesRepeat(0x56, V3NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	other := v3TestKeys(t)
	other.KEMDecapsule, _ = mlkem.GenerateKey768()
	if _, err := OpenV3(sealed, other); err == nil {
		t.Fatal("expected failure with a different decapsulation key")
	}
}

func TestV3RejectsTampering(t *testing.T) {
	keys := v3TestKeys(t)
	sealed, err := SealV3(v3Plain(t), keys, bytesRepeat(0x57, V3NonceSize))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"ed25519 signature", func(b []byte) []byte { b[HeaderSize+V3MetaPrefixSize] ^= 1; return b }},
		{"mldsa signature", func(b []byte) []byte { b[HeaderSize+V3MetaSize-1] ^= 1; return b }},
		{"kem ciphertext", func(b []byte) []byte { b[HeaderSize+V3MetaPrefixSize-1] ^= 1; return b }},
		{"ciphertext", func(b []byte) []byte { b[HeaderSize+V3MetaSize] ^= 1; return b }},
		{"tag", func(b []byte) []byte { b[len(b)-1] ^= 1; return b }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bad := append([]byte(nil), sealed...)
			bad = tc.mutate(bad)
			if _, err := OpenV3(bad, keys); err == nil {
				t.Fatal("expected tampered envelope to be rejected")
			}
		})
	}
}

func TestV3PolicyRejectsDowngrade(t *testing.T) {
	keys := v3TestKeys(t)
	legacyKey, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	ring := NewMemoryKeyring([]Key{{NumericID: 1, Key: legacyKey}}, 1, 1)
	plainV2, err := Encode(Envelope{Version: Version2, Type: 2, Sequence: 7, EventID: 9}, []byte{0x01, 0x00, 0x02, 0x00, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	legacySealed, err := Seal(plainV2, ring, false)
	if err != nil {
		t.Fatal(err)
	}
	v3Sealed, err := SealV3(v3Plain(t), keys, bytesRepeat(0x58, V3NonceSize))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := OpenWithPolicy(legacySealed, ring, keys, Policy{}); err != nil {
		t.Fatalf("default policy must still read v2: %v", err)
	}
	if _, err := OpenWithPolicy(v3Sealed, ring, keys, Policy{}); err != nil {
		t.Fatalf("default policy must read v3: %v", err)
	}
	if _, err := OpenWithPolicy(legacySealed, ring, keys, StrictV3); err == nil {
		t.Fatal("strict v3 policy accepted a v2 envelope")
	}
	if _, err := OpenWithPolicy(v3Sealed, ring, keys, StrictV3); err != nil {
		t.Fatalf("strict v3 policy rejected v3: %v", err)
	}
	if err := Negotiate(Version2, Policy{MinVersion: Version2}); err != nil {
		t.Fatalf("v2 peer under v2 policy: %v", err)
	}
	if err := Negotiate(Version1, Policy{MinVersion: Version2}); err == nil {
		t.Fatal("v1 peer accepted under v2 policy")
	}
	if err := Negotiate(4, Policy{}); err == nil {
		t.Fatal("unknown version accepted")
	}
}

func TestV3ProviderFailures(t *testing.T) {
	plain := v3Plain(t)
	if _, err := SealV3(plain, nil, nil); err == nil {
		t.Fatal("nil seal profile accepted")
	}
	keys := v3TestKeys(t)
	keys.EdPrivate = nil
	if _, err := SealV3(plain, keys, bytesRepeat(0x59, V3NonceSize)); err == nil {
		t.Fatal("missing ed25519 signing key accepted")
	}
	keys = v3TestKeys(t)
	keys.MLDSAPublic = nil
	sealed, err := SealV3(plain, keys, bytesRepeat(0x5a, V3NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenV3(sealed, keys); err == nil {
		t.Fatal("missing mldsa verification key accepted")
	}
	if _, err := OpenV3(sealed, nil); err == nil {
		t.Fatal("nil open profile accepted")
	}
}

func TestV3RejectsHybridFlagOnLegacy(t *testing.T) {
	raw, err := Encode(Envelope{Version: Version2, Type: 2}, []byte{0x01, 0x00, 0x02, 0x00, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	raw[7] = FlagHybrid
	binary.LittleEndian.PutUint32(raw[20:24], crc32.ChecksumIEEE(raw[:20]))
	if _, err := Validate(raw); err == nil {
		t.Fatal("v2 envelope with hybrid flag accepted")
	}
}

func TestV3GoldenVector(t *testing.T) {
	raw, err := os.ReadFile("../../../test-vectors/crypto/hybrid-v3.hex")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' {
			return r
		}
		return -1
	}, string(raw))
	sealed, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	keys := v3TestKeys(t)
	opened, err := OpenWithPolicy(sealed, nil, keys, StrictV3)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Validate(opened)
	if err != nil {
		t.Fatal(err)
	}
	if env.Version != Version3 {
		t.Fatalf("golden vector opened as version %d", env.Version)
	}
}

func TestV3EncodeAndValidatePlain(t *testing.T) {
	plain := v3Plain(t)
	env, err := Validate(plain)
	if err != nil {
		t.Fatal(err)
	}
	if env.Version != Version3 {
		t.Fatalf("got version %d", env.Version)
	}
	_, openErr := Open(plain, nil)
	if openErr == nil {
		t.Fatal("Open must direct v3 callers to OpenV3")
	}
	if !strings.Contains(openErr.Error(), "OpenV3") {
		t.Fatalf("unexpected error: %v", openErr)
	}
}
