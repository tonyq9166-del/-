package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"strings"
	"testing"
)

// Public verification-only vector from GB/T 47471-2026 B.1 pp.20-22,
// already recorded in sm9_signed_2026_test.go. Raw layouts below only remove
// the ASN.1 envelope; no in-process signature generation is an oracle.
func sm9CompatPublicFixture(t *testing.T) (request, []byte, []byte, []byte) {
	t.Helper()
	hx := func(text string) []byte {
		v, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	pub := hx("038182000420ece4de727542988e362122b853fc0c5d291297b9c9529bfb1c1e06a1400bce1b8bab2f76adf258c385132439ceb15822fe5b49e691a91af819e83d1dd3ead538eef52565b5a8227bd0e8d60efcc06f7b5887c7fb03606921018a7b13b830dca904747543f236a64275bf1f2c3c8d4fb442841e8cb8d7885db53cfe9918fdea")
	h := hx("1db43bb0ec8716930e993e0e83143ada67846d4a1e0af7152ebfb00937334c47")
	point := hx("0445a84f20da4f655c0b60e7d2a47ee63fcf9c959a95814a82bee10997ab6054a37adc10056922abdfb162b6b8fe7b387d5583ea4290527e94dd41c950144e9061")
	der, err := asn1.Marshal(sm9Signature2026{h, asn1.BitString{Bytes: point, BitLength: 520}})
	if err != nil {
		t.Fatal(err)
	}
	return request{Command: "sm9Verify", MasterPublic: encoded(pub), Identity: encoded([]byte("alice@example.com")), Input: encoded([]byte("Hello World!"))}, der, append(bytes.Clone(h), point...), append(bytes.Clone(h), point[1:]...)
}

func TestSM9SignatureCompatibilityPublishedVector(t *testing.T) {
	base, der, raw97, raw96 := sm9CompatPublicFixture(t)
	raw65 := append(bytes.Clone(raw97[:32]), 2|raw97[96]&1)
	raw65 = append(raw65, raw97[33:65]...)
	for _, sample := range []struct {
		name string
		data []byte
	}{{"asn1-der", der}, {"h-point", raw97}, {"h-xy", raw96}, {"h-compressed-point", raw65}} {
		t.Run(sample.name, func(t *testing.T) {
			original := bytes.Clone(sample.data)
			req := base
			req.Signature = encoded(sample.data)
			req.LearningTrace = true
			got, err := handle(req)
			if err != nil || got["verified"] != true {
				t.Fatalf("published verify: %v %v", got, err)
			}
			if got["signatureFormat"] != sample.name || got["signatureBytes"] != len(sample.data) {
				t.Fatalf("wrong provenance: %v", got)
			}
			if sample.name == "asn1-der" {
				if _, exists := got["normalizedSignature"]; exists {
					t.Fatal("original DER needlessly duplicated")
				}
			} else if got["normalizedSignature"] != encoded(der) {
				t.Fatal("raw envelope changed h or S")
			}
			if !bytes.Equal(original, sample.data) {
				t.Fatal("source signature mutated")
			}
			if got["learningSteps"] == nil {
				t.Fatal("actual native trace absent")
			}
			for _, wrong := range []string{"message", "identity", "signature"} {
				t.Run(wrong, func(t *testing.T) {
					negative := req
					switch wrong {
					case "message":
						negative.Input = encoded([]byte("Hello World?"))
					case "identity":
						negative.Identity = encoded([]byte("bob@example.com"))
					case "signature":
						altered := bytes.Clone(sample.data)
						if sample.name == "asn1-der" {
							altered[4] ^= 1
						} else {
							altered[0] ^= 1
						}
						negative.Signature = encoded(altered)
					}
					got, err := handle(negative)
					if err != nil || got["verified"] != false {
						t.Fatalf("wrong %s must be actual false: %v %v", wrong, got, err)
					}
				})
			}
		})
	}
}

// Public verification material supplied in the user's reference DOCX. These
// compressed and uncompressed encodings are independently present in the
// document; no locally generated signature is used as the expected result.
func TestSM9SignatureCompatibilityCompressedDocument(t *testing.T) {
	hx := func(s string) []byte {
		v, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	pub := hx("3849d318a928dec5cf142cbac16764ac1910461602e25b8cebe2da08f24f9b316f666ca864578be29bdeea72382e46e7885ceb1187c204c6a79fe287998b44783e300ce8d8ca363b1964414d447eea2261a4acf3e9a784183fed33c7aadf9fff379c9ae6637992f73f5e662135da7c36deefa2620db2fadb5e2d0da9278e097e")
	sig := hx("ac3b84d372705c5973948457a0b969586b081d4461566d318ae8a14fc42d82cb02587b252ca1a1d1f1c78b5270563fc6751d3df1fcc87d163538f0adab9aa80761")
	uncompressed := hx("ac3b84d372705c5973948457a0b969586b081d4461566d318ae8a14fc42d82cb04587b252ca1a1d1f1c78b5270563fc6751d3df1fcc87d163538f0adab9aa8076171ad1e40df7e2f96e24fc4f41a81a61d2c5ed1513ccad2e6614d0eaa8de29afe")
	base := request{Command: "sm9Verify", MasterPublic: encoded(pub), Identity: encoded([]byte("ADMIN")), Input: encoded(hx("51fded0bd62b9cd5a69c220f7dced46f5874449efb8acbbf20c46766924ff2a9")), Signature: encoded(sig), LearningTrace: true}
	adapted, err := normalizeSM9VerificationSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	h, point, ok := sm9SignatureParts(adapted.DER)
	if !ok || !bytes.Equal(h, uncompressed[:32]) || !bytes.Equal(point.Bytes, uncompressed[32:]) {
		t.Fatal("decompression differs from document's original uncompressed signature")
	}
	got, err := handle(base)
	if err != nil || got["verified"] != true || got["signatureFormat"] != "h-compressed-point" || got["signatureBytes"] != 65 || got["learningSteps"] == nil {
		t.Fatalf("document compressed verify: %v %v", got, err)
	}
	for _, name := range []string{"id", "message", "h", "parity"} {
		t.Run(name, func(t *testing.T) {
			req := base
			switch name {
			case "id":
				req.Identity = encoded([]byte("admin"))
			case "message":
				req.Input = encoded([]byte("wrong message"))
			case "h":
				altered := bytes.Clone(sig)
				altered[0] ^= 1
				req.Signature = encoded(altered)
			case "parity":
				altered := bytes.Clone(sig)
				altered[32] ^= 1
				req.Signature = encoded(altered)
			}
			got, err := handle(req)
			if err != nil || got["verified"] != false {
				t.Fatalf("wrong %s accepted: %v %v", name, got, err)
			}
		})
	}
	for _, name := range []string{"short", "trailing", "prefix", "zero-h", "high-h", "invalid-x", "zero-x"} {
		t.Run(name, func(t *testing.T) {
			altered := bytes.Clone(sig)
			switch name {
			case "short":
				altered = altered[:64]
			case "trailing":
				altered = append(altered, 0)
			case "prefix":
				altered[32] = 4
			case "zero-h":
				clear(altered[:32])
			case "high-h":
				for i := range altered[:32] {
					altered[i] = 255
				}
			case "invalid-x":
				for i := 33; i < len(altered); i++ {
					altered[i] = 255
				}
			case "zero-x":
				clear(altered[33:])
			}
			req := base
			req.Signature = encoded(altered)
			got, err := handle(req)
			if err == nil || got != nil {
				t.Fatalf("bad %s accepted: %v %v", name, got, err)
			}
		})
	}
}

func TestSM9SignatureCompatibilityBadRawMaterial(t *testing.T) {
	base, _, raw97, raw96 := sm9CompatPublicFixture(t)
	zeroH, highH, badPrefix, badPoint, infinity := bytes.Clone(raw97), bytes.Clone(raw97), bytes.Clone(raw97), bytes.Clone(raw97), bytes.Clone(raw97)
	clear(zeroH[:32])
	for i := range highH[:32] {
		highH[i] = 255
	}
	badPrefix[32] = 2
	badPoint[40] ^= 1
	clear(infinity[33:])
	for _, sample := range []struct {
		name      string
		data      []byte
		errorPart string
	}{
		{"short", raw96[:95], "格式无法识别"}, {"long", append(bytes.Clone(raw97), 0), "格式无法识别"},
		{"zero-h", zeroH, "h 必须"}, {"high-h", highH, "h 必须"}, {"point-prefix", badPrefix, "65 字节"},
		{"off-curve", badPoint, "G1 曲线点"}, {"infinity", infinity, "无穷远点"},
	} {
		t.Run(sample.name, func(t *testing.T) {
			req := base
			req.Signature = encoded(sample.data)
			got, err := handle(req)
			if err == nil || got != nil || !strings.Contains(err.Error(), sample.errorPart) {
				t.Fatalf("wanted precise material error, got %v %v", got, err)
			}
		})
	}
	// A raw h may itself start with ASN.1's SEQUENCE tag. It remains raw.
	raw97[0] = 0x30
	base.Signature = encoded(raw97)
	got, err := handle(base)
	if err != nil || got["verified"] != false || got["signatureFormat"] != "h-point" {
		t.Fatalf("raw 0x30 prefix: %v %v", got, err)
	}
	// Even a matching ASN.1 outer-length byte must not suppress a valid raw
	// envelope when the complete h/S DER structure is absent.
	for _, raw := range [][]byte{bytes.Clone(raw97), bytes.Clone(raw96)} {
		raw[0], raw[1] = 0x30, byte(len(raw)-2)
		base.Signature = encoded(raw)
		got, err := handle(base)
		if err != nil || got["verified"] != false || got["signatureFormat"] == "asn1-der" {
			t.Fatalf("raw matching outer DER length: %v %v", got, err)
		}
	}
}

func TestSM9SignatureCompatibilityLegacyDERNegative(t *testing.T) {
	base, der, raw97, _ := sm9CompatPublicFixture(t)
	base.Signature = encoded([]byte{0x30, 0})
	if got, err := handle(base); err != nil || got["verified"] != false {
		t.Fatalf("legacy empty DER sequence: %v %v", got, err)
	}
	for _, sample := range []struct {
		name  string
		h     []byte
		point asn1.BitString
	}{
		{"empty-point", raw97[:32], asn1.BitString{}},
		{"zero-h", make([]byte, 32), asn1.BitString{Bytes: raw97[32:], BitLength: 520}},
		{"empty-h", nil, asn1.BitString{Bytes: raw97[32:], BitLength: 520}},
		{"bad-point", raw97[:32], asn1.BitString{Bytes: append([]byte{4, 1}, make([]byte, 63)...), BitLength: 520}},
	} {
		t.Run(sample.name, func(t *testing.T) {
			material, err := asn1.Marshal(sm9Signature2026{sample.h, sample.point})
			if err != nil {
				t.Fatal(err)
			}
			req := base
			req.Signature = encoded(material)
			got, err := handle(req)
			if err != nil || got["verified"] != false || got["detail"] == "" {
				t.Fatalf("legacy DER invalid value must safely fail: %v %v", got, err)
			}
		})
	}
	base.Signature = encoded(append(bytes.Clone(der), 0))
	if got, err := handle(base); err == nil || got != nil {
		t.Fatalf("trailing bytes accepted: %v %v", got, err)
	}
}
