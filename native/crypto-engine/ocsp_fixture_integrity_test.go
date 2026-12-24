package main

// These tests deliberately use the standard library only so fixture integrity
// can be checked separately. They do NOT replace OCSP authentication/CertID tests.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"testing"
)

func ocspAppendNullSingleFixture(t *testing.T, original []byte) []byte {
	t.Helper()
	var raw asn1.RawValue
	if rest, err := asn1.Unmarshal(original, &raw); err != nil || len(rest) != 0 || raw.Class != 0 || raw.Tag != asn1.TagSequence || !raw.IsCompound {
		t.Fatal("fixture is not a complete universal SEQUENCE")
	}
	body := append(append([]byte(nil), raw.Bytes...), 5, 0)
	// Marshal prioritizes FullBytes. Without clearing it, mutating Bytes has
	// no effect and the purported bad response remains the original response.
	raw.FullBytes = nil
	raw.Bytes = body
	modified, err := asn1.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original, modified) {
		t.Fatal("negative fixture mutation did not change the encoded bytes")
	}
	var check asn1.RawValue
	if rest, err := asn1.Unmarshal(modified, &check); err != nil || len(rest) != 0 || !bytes.Equal(check.Bytes, body) {
		t.Fatal("negative fixture does not contain the exact appended field")
	}
	return modified
}

func TestOCSPFixtureDiscardsPreservedRawEncoding(t *testing.T) {
	input, err := asn1.Marshal(struct{ Serial int }{7})
	if err != nil {
		t.Fatal(err)
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(input, &raw); err != nil {
		t.Fatal(err)
	}
	raw.Bytes = append(append([]byte(nil), raw.Bytes...), 5, 0)
	unchanged, err := asn1.Marshal(raw)
	if err != nil || !bytes.Equal(input, unchanged) {
		t.Fatal("expected standard-library FullBytes precedence was not reproduced")
	}
	modified := ocspAppendNullSingleFixture(t, input)
	var parsed struct{ Serial int }
	if rest, err := asn1.Unmarshal(modified, &parsed); err != nil || len(rest) != 0 || parsed.Serial != 7 {
		t.Fatal("expected known-struct trailing-field behavior was not reproduced")
	}
	canonical, err := asn1.Marshal(parsed)
	if err != nil || bytes.Equal(canonical, modified) {
		t.Fatal("canonical re-encoding must expose the unparsed trailing field")
	}
}

func TestOCSPFixtureCrossesDERLengthBoundaries(t *testing.T) {
	for _, size := range []int{0, 1, 123, 124, 125, 126, 127, 128, 255, 256, 65535} {
		original, err := asn1.Marshal(struct{ Content []byte }{bytes.Repeat([]byte{0xA5}, size)})
		if err != nil {
			t.Fatal(err)
		}
		before := append([]byte(nil), original...)
		modified := ocspAppendNullSingleFixture(t, original)
		if !bytes.Equal(before, original) || len(modified) <= len(original) {
			t.Fatalf("fixture altered caller bytes or did not grow: %d", size)
		}
	}
}

func TestOCSPFixtureCanBeResignedWithoutLosingMutation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	original, err := asn1.Marshal(struct{ Serial int }{9})
	if err != nil {
		t.Fatal(err)
	}
	modified := ocspAppendNullSingleFixture(t, original)
	digest := sha256.Sum256(modified)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil || !ecdsa.VerifyASN1(&key.PublicKey, digest[:], signature) {
		t.Fatal("actual ECDSA signature of the modified fixture did not verify")
	}
	oldDigest := sha256.Sum256(original)
	if ecdsa.VerifyASN1(&key.PublicKey, oldDigest[:], signature) {
		t.Fatal("signature unexpectedly verified the original fixture")
	}
}
