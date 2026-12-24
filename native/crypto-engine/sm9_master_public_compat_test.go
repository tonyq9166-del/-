package main

import (
	"bytes"
	"encoding/asn1"
	"testing"
)

func TestSM9MasterPublicRepresentationsPublishedVector(t *testing.T) {
	base, signature, _, _ := sm9CompatPublicFixture(t)
	der, err := decode(base.MasterPublic, "test public key")
	if err != nil {
		t.Fatal(err)
	}
	var bit asn1.BitString
	if _, err = asn1.Unmarshal(der, &bit); err != nil {
		t.Fatal(err)
	}
	point := bit.Bytes
	wrapped, err := asn1.Marshal(struct{ Point asn1.BitString }{bit})
	if err != nil {
		t.Fatal(err)
	}
	compressed := append([]byte{2 | point[len(point)-1]&1}, point[1:65]...)
	compressedDER, err := asn1.Marshal(asn1.BitString{Bytes: compressed, BitLength: len(compressed) * 8})
	if err != nil {
		t.Fatal(err)
	}
	compressedWrapped, err := asn1.Marshal(struct{ Point asn1.BitString }{asn1.BitString{Bytes: compressed, BitLength: len(compressed) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct {
		name     string
		material []byte
	}{
		{"raw-coordinates-128", point[1:]}, {"uncompressed-129", point},
		{"bit-string-der", der}, {"sequence-bit-string", wrapped},
		{"compressed-bit-string", compressedDER}, {"compressed-sequence-bit-string", compressedWrapped},
	} {
		t.Run(sample.name, func(t *testing.T) {
			original := bytes.Clone(sample.material)
			pub, err := unmarshalSM9SignMasterPublicCompatible(sample.material)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pub.Bytes(), point) || !bytes.Equal(sample.material, original) {
				t.Fatal("coordinates or original input changed")
			}
			req := base
			req.MasterPublic = encoded(sample.material)
			req.Signature = encoded(signature)
			req.LearningTrace = true
			got, err := handle(req)
			if err != nil || got["verified"] != true || got["learningSteps"] == nil {
				t.Fatalf("published actual signature: %v %v", got, err)
			}
			req.Identity = encoded([]byte("wrong_identity"))
			got, err = handle(req)
			if err != nil || got["verified"] != false {
				t.Fatalf("wrong identity: %v %v", got, err)
			}
		})
	}
}

func TestSM9MasterPublicCompatibilityRejectsMalformedValues(t *testing.T) {
	base, signature, _, _ := sm9CompatPublicFixture(t)
	der, _ := decode(base.MasterPublic, "test public key")
	var bit asn1.BitString
	_, _ = asn1.Unmarshal(der, &bit)
	point := bit.Bytes
	offCurve := bytes.Clone(point)
	offCurve[len(offCurve)-1] ^= 1
	badPrefix := bytes.Clone(point)
	badPrefix[0] = 5
	wrongOrder := bytes.Clone(point)
	copy(wrongOrder[1:33], point[33:65])
	copy(wrongOrder[33:65], point[1:33])
	emptyDER, _ := asn1.Marshal(asn1.BitString{})
	trailingPointDER, _ := asn1.Marshal(asn1.BitString{Bytes: append(bytes.Clone(point), 0), BitLength: 130 * 8})
	for _, sample := range []struct {
		name     string
		material []byte
	}{
		{"empty", nil}, {"empty-bit-string", emptyDER}, {"short-127", point[1:128]},
		{"trailing-point", append(bytes.Clone(point), 0)}, {"trailing-der", append(bytes.Clone(der), 0)},
		{"trailing-inside-der", trailingPointDER}, {"wrong-prefix", badPrefix}, {"off-curve", offCurve},
		{"zero-coordinates", make([]byte, 128)}, {"infinity-point", append([]byte{4}, make([]byte, 128)...)},
		{"unsupported-coordinate-order", wrongOrder},
	} {
		t.Run(sample.name, func(t *testing.T) {
			req := base
			req.MasterPublic = encoded(sample.material)
			req.Signature = encoded(signature)
			got, err := handle(req)
			if err == nil || got != nil {
				t.Fatalf("bad master accepted: %v %v", got, err)
			}
		})
	}
}
