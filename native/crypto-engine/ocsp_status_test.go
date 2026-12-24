package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"
	"testing"
	"time"
)

func statusTLV(t *testing.T, class, tag int, constructed bool, body []byte) []byte {
	t.Helper()
	b, e := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: constructed, Bytes: body})
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func statusRaw(t *testing.T, b []byte) asn1.RawValue {
	t.Helper()
	var v asn1.RawValue
	r, e := asn1.Unmarshal(b, &v)
	if e != nil || len(r) != 0 {
		t.Fatalf("invalid test fixture %x: %v", b, e)
	}
	return v
}
func statusTime(t *testing.T, s string) []byte { return statusTLV(t, 0, 24, false, []byte(s)) }
func statusReason(t *testing.T, n int) []byte {
	t.Helper()
	b, e := asn1.Marshal(asn1.Enumerated(n))
	if e != nil {
		t.Fatal(e)
	}
	return statusTLV(t, 2, 0, true, b)
}
func TestOCSPStatusValidChoices(t *testing.T) {
	now := time.Date(2026, 9, 19, 8, 0, 0, 0, time.UTC)
	stamp := statusTime(t, "20260919070000Z")
	for _, tag := range []int{0, 2} {
		t.Run(fmt.Sprint(tag), func(t *testing.T) {
			got, e := ocspCertificateStatus(statusRaw(t, statusTLV(t, 2, tag, false, nil)), now, 5*time.Minute)
			if e != nil || got != map[int]string{0: "good", 2: "unknown"}[tag] {
				t.Fatalf("%s %v", got, e)
			}
		})
	}
	for _, reason := range []int{-100, 0, 1, 2, 3, 4, 5, 6, 8, 9, 10} {
		t.Run(fmt.Sprintf("revoked-%d", reason), func(t *testing.T) {
			b := bytes.Clone(stamp)
			if reason != -100 {
				b = append(b, statusReason(t, reason)...)
			}
			v := statusRaw(t, statusTLV(t, 2, 1, true, b))
			before := bytes.Clone(v.FullBytes)
			got, e := ocspCertificateStatus(v, now, 5*time.Minute)
			if e != nil || got != "revoked" {
				t.Fatalf("%s %v", got, e)
			}
			if !bytes.Equal(before, v.FullBytes) {
				t.Fatal("signed input changed")
			}
		})
	}
}
func TestOCSPStatusRejectsNestedUnconsumedFields(t *testing.T) {
	now := time.Date(2026, 9, 19, 8, 0, 0, 0, time.UTC)
	stamp := statusTime(t, "20260919070000Z")
	reason := statusReason(t, 1)
	cases := map[string][]byte{
		"extra-null":        append(bytes.Clone(stamp), 5, 0),
		"after-reason":      append(append(bytes.Clone(stamp), reason...), 5, 0),
		"duplicate-reason":  append(append(bytes.Clone(stamp), reason...), reason...),
		"wrong-context":     append(bytes.Clone(stamp), statusTLV(t, 2, 1, true, []byte{10, 1, 1})...),
		"primitive-reason":  append(bytes.Clone(stamp), statusTLV(t, 2, 0, false, []byte{10, 1, 1})...),
		"integer-reason":    append(bytes.Clone(stamp), statusTLV(t, 2, 0, true, []byte{2, 1, 1})...),
		"reason-with-tail":  append(bytes.Clone(stamp), statusTLV(t, 2, 0, true, []byte{10, 1, 1, 5, 0})...),
		"empty-reason":      append(bytes.Clone(stamp), statusTLV(t, 2, 0, true, nil)...),
		"nonminimal-reason": append(bytes.Clone(stamp), statusTLV(t, 2, 0, true, []byte{10, 2, 0, 1})...),
	}
	for _, n := range []int{-1, 7, 11, 999} {
		cases[fmt.Sprint("enum-", n)] = append(bytes.Clone(stamp), statusReason(t, n)...)
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := ocspCertificateStatus(statusRaw(t, statusTLV(t, 2, 1, true, b)), now, 5*time.Minute); e == nil {
				t.Fatal("unconsumed/invalid RevokedInfo accepted")
			}
		})
	}
}
func TestOCSPStatusTimeAndTags(t *testing.T) {
	now := time.Date(2026, 9, 19, 8, 0, 0, 0, time.UTC)
	for _, s := range []string{"20260919070000.1Z", "20260919070000+0000", "202609190700Z", "20260230070000Z", "20260919080600Z", "20260919070000", "00010101000000Z"} {
		t.Run(s, func(t *testing.T) {
			if _, e := ocspCertificateStatus(statusRaw(t, statusTLV(t, 2, 1, true, statusTime(t, s))), now, 5*time.Minute); e == nil {
				t.Fatal("bad time accepted")
			}
		})
	}
	// Exact application clock-skew boundary remains unchanged.
	if _, e := ocspCertificateStatus(statusRaw(t, statusTLV(t, 2, 1, true, statusTime(t, "20260919080500Z"))), now, 5*time.Minute); e != nil {
		t.Fatal(e)
	}
	for _, v := range []asn1.RawValue{{Class: 0, Tag: 0}, {Class: 2, Tag: 3}, {Class: 2, Tag: 1}, {Class: 2, Tag: 0, IsCompound: true}, {Class: 2, Tag: 2, Bytes: []byte{0}}, {Class: 2, Tag: 1, IsCompound: true, Bytes: []byte{24, 4, 1}}} {
		if _, e := ocspCertificateStatus(v, now, 5*time.Minute); e == nil {
			t.Fatalf("bad tag accepted: %+v", v)
		}
	}
	if _, e := ocspCertificateStatus(statusRaw(t, statusTLV(t, 2, 1, true, statusTLV(t, 0, 23, false, []byte("260919070000Z")))), now, 5*time.Minute); e == nil {
		t.Fatal("UTCTime accepted")
	}
}
func TestOCSPStatusSignedCounterexample(t *testing.T) {
	// This is a real signed DER status envelope, not an OCSP responder/trust test.
	// The old nested-struct decode accepts an appended NULL; an outer RawValue
	// round-trip and a mathematically valid signature do not detect that omission.
	stamp := statusTime(t, "20260919070000Z")
	bad := statusRaw(t, statusTLV(t, 2, 1, true, append(append(stamp, statusReason(t, 1)...), 5, 0)))
	outer, e := asn1.Marshal(struct{ Status asn1.RawValue }{bad})
	if e != nil {
		t.Fatal(e)
	}
	var decoded struct{ Status asn1.RawValue }
	if _, e = asn1.Unmarshal(outer, &decoded); e != nil {
		t.Fatal(e)
	}
	remarshal, e := asn1.Marshal(decoded)
	if e != nil || !bytes.Equal(outer, remarshal) {
		t.Fatal("outer round-trip changed RawValue")
	}
	var legacy struct {
		Time   time.Time       `asn1:"generalized"`
		Reason asn1.Enumerated `asn1:"explicit,tag:0,optional"`
	}
	wrapped := statusTLV(t, 0, 16, true, bad.Bytes)
	rest, e := asn1.Unmarshal(wrapped, &legacy)
	if e != nil || len(rest) != 0 || legacy.Time.IsZero() {
		t.Fatalf("did not reproduce old decode: %v", e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(outer)
	sig, e := ecdsa.SignASN1(rand.Reader, key, h[:])
	if e != nil || !ecdsa.VerifyASN1(&key.PublicKey, h[:], sig) {
		t.Fatal("fixture signature invalid")
	}
	if _, e = ocspCertificateStatus(decoded.Status, time.Date(2026, 9, 19, 8, 0, 0, 0, time.UTC), 5*time.Minute); e == nil {
		t.Fatal("signed trailing member accepted")
	}
}
