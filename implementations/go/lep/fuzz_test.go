// SPDX-License-Identifier: Apache-2.0
package lep_test

import (
	"testing"

	"github.com/laststate/protocol/implementations/go/lep"
)

// FuzzValidate asserts that Validate never panics on arbitrary input. LEP must
// bound all lengths before allocation and reject malformed framing, not crash.
func FuzzValidate(f *testing.F) {
	// Seed with a known-valid envelope plus boundary cases.
	if valid, err := lep.Encode(lep.Envelope{Version: lep.Version2}, nil); err == nil {
		f.Add(valid)
	}
	f.Add([]byte{})
	f.Add([]byte("LSTP"))
	f.Add(append([]byte("LSTP\x02"), make([]byte, 64)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = lep.Validate(data) // must not panic
	})
}

// FuzzParseTLVs asserts that TLV parsing never panics on arbitrary payloads.
func FuzzParseTLVs(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = lep.ParseTLVs(data) // must not panic
	})
}
