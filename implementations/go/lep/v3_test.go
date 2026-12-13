// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package lep

import (
	"bytes"
	"crypto/ecdh"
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

func TestV3GeneratedKeys(t *testing.T) {
	keys, err := NewV3Keys()
	if err != nil {
		t.Fatal(err)
	}
	if keys.X25519Secret == nil || keys.KEMDecapsule == nil || keys.KEMEncapsule == nil ||
		len(keys.EdPrivate) != ed25519.PrivateKeySize || keys.MLDSAPrivate == nil {
		t.Fatal("generated profile is incomplete")
	}
	plain := v3Plain(t)
	sealed, err := SealV3(plain, keys, bytesRepeat(0x61, V3NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenV3(sealed, keys)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatal("generated profile round trip mismatch")
	}
}

func TestV3SeedValidation(t *testing.T) {
	validX := bytesRepeat(0x11, V3X25519PrivateSize)
	validKEM := bytesRepeat(0x22, V3KEMSeedSize)
	validEd := bytesRepeat(0x33, ed25519.SeedSize)
	validML := bytesRepeat(0x44, 32)

	tests := []struct {
		name   string
		x, kem []byte
		ed, ml []byte
	}{
		{"short x25519", validKEM[:1], validKEM, validEd, validML},
		{"short kem", validX, validKEM[:8], validEd, validML},
		{"short ed25519", validX, validKEM, validEd[:4], validML},
		{"short mldsa", validX, validKEM, validEd, validML[:4]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := V3KeysFromSeeds(tc.x, tc.kem, tc.ed, tc.ml); err == nil {
				t.Fatal("invalid seed accepted")
			}
		})
	}
}

func TestV3SealRejectsMalformedInputs(t *testing.T) {
	keys := v3TestKeys(t)
	plain := v3Plain(t)

	if _, err := SealV3(plain[:10], keys, nil); err == nil {
		t.Fatal("malformed envelope accepted")
	}
	if _, err := SealV3(plain, keys, bytesRepeat(0x62, V3NonceSize-1)); err == nil {
		t.Fatal("short nonce accepted")
	}
	v2, err := Encode(Envelope{Version: Version2, Type: 2}, []byte{0x01, 0x00, 0x02, 0x00, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SealV3(v2, keys, bytesRepeat(0x63, V3NonceSize)); err == nil {
		t.Fatal("v2 envelope accepted for v3 seal")
	}
	tampered := append([]byte(nil), plain...)
	tampered[7] = FlagTruncated
	if _, err := SealV3(tampered, keys, bytesRepeat(0x64, V3NonceSize)); err == nil {
		t.Fatal("flagged envelope accepted for v3 seal")
	}

}

func TestV3OpenRejectsMalformedInputs(t *testing.T) {
	keys := v3TestKeys(t)
	sealed, err := SealV3(v3Plain(t), keys, bytesRepeat(0x66, V3NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	badFlags := append([]byte(nil), sealed...)
	badFlags[7] = FlagAuthenticated
	if _, err := OpenV3(badFlags, keys); err == nil {
		t.Fatal("non-hybrid envelope accepted by OpenV3")
	}

	badKey := v3TestKeys(t)
	badKey.EdPublic = ed25519.PublicKey(bytesRepeat(0x67, ed25519.PublicKeySize))
	if _, err := OpenV3(sealed, badKey); err == nil {
		t.Fatal("wrong verification key accepted")
	}

	badOpen := v3TestKeys(t)
	badOpen.X25519Secret, err = ecdh.X25519().NewPrivateKey(bytesRepeat(0x68, V3X25519PrivateSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenV3(sealed, badOpen); err == nil {
		t.Fatal("wrong decapsulation identity accepted")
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
