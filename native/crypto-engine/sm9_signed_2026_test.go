package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm9"
	"testing"
	"time"
)

// Public verification material transcribed from GB/T47471-2026 B.1,
// PDF pages 20-22. No private key or locally generated signature is used.
func TestSM9Signed2026PublishedSignature(t *testing.T) {
	decodeHex := func(s string) []byte {
		v, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	point := decodeHex("0420ece4de727542988e362122b853fc" +
		"0c5d291297b9c9529bfb1c1e06a1400b" +
		"ce1b8bab2f76adf258c385132439ceb1" +
		"5822fe5b49e691a91af819e83d1dd3ea" +
		"d538eef52565b5a8227bd0e8d60efcc0" +
		"6f7b5887c7fb03606921018a7b13b830" +
		"dca904747543f236a64275bf1f2c3c8d" +
		"4fb442841e8cb8d7885db53cfe9918fdea")
	pubDER, err := asn1.Marshal(asn1.BitString{Bytes: point, BitLength: len(point) * 8})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sm9.UnmarshalSignMasterPublicKeyASN1(pubDER)
	if err != nil {
		t.Fatal(err)
	}
	h := decodeHex("1db43bb0ec8716930e993e0e83143ada67846d4a1e0af7152ebfb00937334c47")
	s := decodeHex("0445a84f20da4f655c0b60e7d2a47ee63fcf9c959a95814a82bee10997ab6054a37adc10056922abdfb162b6b8fe7b387d5583ea4290527e94dd41c950144e9061")
	sig, err := asn1.Marshal(sm9Signature2026{h, asn1.BitString{Bytes: s, BitLength: len(s) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	if !sm9.VerifyASN1(pub, []byte("alice@example.com"), 1, []byte("Hello World!"), sig) {
		t.Fatal("published signature does not verify with identityData")
	}
	if sm9.VerifyASN1(pub, []byte("bob@example.com"), 1, []byte("Hello World!"), sig) || sm9.VerifyASN1(pub, []byte("alice@example.com"), 1, []byte("Hello World?"), sig) {
		t.Fatal("published signature accepted wrong identity or content")
	}
}

func TestSM9Signed2026Materials(t *testing.T) {
	master, err := sm9.GenerateSignMasterKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := []byte("alice@example.com")
	user, err := master.GenerateUserKey(uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	identifier, err := asn1.Marshal(struct {
		Version int
		Type    asn1.ObjectIdentifier
		Alias   string `asn1:"utf8"`
		Data    []byte
		Start   time.Time `asn1:"generalized"`
	}{0, asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302}, "SM9", uid, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(body sm9SignedBody2026) []byte {
		inner, e := asn1.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		der, e := asn1.Marshal(auth2026Wrapper{Type: sm9SignedOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
		if e != nil {
			t.Fatal(e)
		}
		return der
	}
	for _, attrs := range []bool{false, true} {
		for _, detached := range []bool{false, true} {
			content := []byte("SM9 SignedData 原文")
			signer := sm9Signer2026{Version: 2, Identifier: asn1.RawValue{FullBytes: identifier}, Digest: pkix.AlgorithmIdentifier{Algorithm: sm9DigestOID2026}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: sm9SignatureOID2026}}
			input := content
			if attrs {
				digest := sm3.Sum(content)
				encoded, _ := asn1.Marshal(digest[:])
				signer.Attributes = []auth2026Attribute{{Type: sm9MessageDigestOID2026, Values: []asn1.RawValue{{FullBytes: encoded}}}}
				input, err = asn1.MarshalWithParams(signer.Attributes, "set")
				if err != nil {
					t.Fatal(err)
				}
			}
			signature, err := sm9.SignASN1(rand.Reader, user, input)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = asn1.Unmarshal(signature, &signer.Signature); err != nil {
				t.Fatal(err)
			}
			body := sm9SignedBody2026{Version: 2, Digests: []pkix.AlgorithmIdentifier{signer.Digest}, Content: sm9Encap2026{Type: sm9DataOID2026}, Signers: []sm9Signer2026{signer}}
			var external []byte
			if detached {
				external = content
			} else {
				encoded, _ := asn1.Marshal(content)
				body.Content.Content = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: encoded}
			}
			der := wrap(body)
			generated, genErr := createSM9Signed2026(content, identifier, user, master.PublicKey(), detached, attrs)
			if genErr != nil {
				t.Fatal(genErr)
			}
			if count, e := verifySM9Signed2026(generated, external, master.PublicKey()); e != nil || count != 1 {
				t.Fatalf("generated signature: %v", e)
			}
			wrongMaster, e := sm9.GenerateSignMasterKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = verifySM9Signed2026(generated, external, wrongMaster.PublicKey()); e == nil {
				t.Fatal("wrong master accepted")
			}
			if value, e := createSM9Signed2026(content, identifier, user, wrongMaster.PublicKey(), detached, attrs); e == nil || value != nil {
				t.Fatal("mismatched master produced container")
			}
			materials, err := parseSM9Signed2026(der, external)
			if err != nil || len(materials) != 1 {
				t.Fatalf("attrs=%v detached=%v: %v", attrs, detached, err)
			}
			m := materials[0]
			if !bytes.Equal(m.SignedBytes, input) || !bytes.Equal(m.IdentifierDER, identifier) || !bytes.Equal(m.IdentityData, uid) || !sm9.VerifyASN1(master.PublicKey(), uid, 1, m.SignedBytes, m.SignatureDER) {
				t.Fatal("signature input or identity changed")
			}
			if detached {
				if _, err := parseSM9Signed2026(der, nil); err == nil {
					t.Fatal("missing detached input accepted")
				}
			}
			for _, mutation := range []func(*sm9SignedBody2026){
				func(b *sm9SignedBody2026) { b.Version = 1 },
				func(b *sm9SignedBody2026) { b.Signers[0].Version = 1 },
				func(b *sm9SignedBody2026) { b.Signers[0].Signature.S = asn1.BitString{} },
				func(b *sm9SignedBody2026) { b.Signers[0].Identifier = asn1.RawValue{FullBytes: []byte{12, 1, 65}} },
			} {
				var outer auth2026Wrapper
				asn1.Unmarshal(der, &outer)
				var bad sm9SignedBody2026
				asn1.Unmarshal(outer.Content.Bytes, &bad)
				mutation(&bad)
				if _, err := parseSM9Signed2026(wrap(bad), external); err == nil {
					t.Fatal("malformed signed data accepted")
				}
			}
			if attrs {
				body.Signers[0].Attributes = append(body.Signers[0].Attributes, body.Signers[0].Attributes[0])
				if _, err := parseSM9Signed2026(wrap(body), external); err == nil {
					t.Fatal("duplicate digest attribute accepted")
				}
			}
		}
	}
}

func TestSM9Signed2026Commands(t *testing.T) {
	master, err := sm9.GenerateSignMasterKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := []byte("alice@example.com")
	user, err := master.GenerateUserKey(uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	masterDER, err := master.PublicKey().MarshalASN1()
	if err != nil {
		t.Fatal(err)
	}
	userDER, err := user.MarshalASN1()
	if err != nil {
		t.Fatal(err)
	}
	for _, detached := range []bool{false, true} {
		for _, plain := range [][]byte{[]byte{}, []byte("真实命令内容")} {
			r, err := invokeInputContract(t, map[string]any{"command": "sm9Sign", "parameterSet": "sm9-signed-2026", "masterPublic": encoded(masterDER), "userPrivate": encoded(userDER), "identity": encoded(uid), "input": encoded(plain), "detached": detached})
			if err != nil {
				t.Fatal(err)
			}
			verify := map[string]any{"command": "sm9Verify", "parameterSet": "sm9-signed-2026", "masterPublic": encoded(masterDER), "signature": r["signature"].(string), "input": encoded(plain)}
			result, err := invokeInputContract(t, verify)
			if err != nil || result["verified"] != true {
				t.Fatalf("command verification %v", err)
			}
			if detached {
				delete(verify, "input")
				if _, err = invokeInputContract(t, verify); err == nil {
					t.Fatal("missing detached content accepted")
				}
				verify["input"] = encoded([]byte("wrong"))
				if _, err = invokeInputContract(t, verify); err == nil {
					t.Fatal("wrong detached content accepted")
				}
			}
		}
	}
	if _, err := handle(request{Command: "sm9Sign", ParameterSet: "unknown"}); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

func TestSM9IdentifierOptionalFields(t *testing.T) {
	base, err := defaultSM9Identifier2026([]byte("alice"), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var original asn1.RawValue
	asn1.Unmarshal(base, &original)
	// Add valid explicit end date then corrupt its inner type. Date metadata
	// is structurally checked, not mistaken for certificate validity/trust.
	end, err := asn1.MarshalWithParams(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "generalized")
	if err != nil {
		t.Fatal(err)
	}
	tagged, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: end})
	raw := original
	raw.Bytes = append(append([]byte{}, original.Bytes...), tagged...)
	if _, err := sm9IdentifierData2026(raw); err != nil {
		t.Fatal(err)
	}
	wrong, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: []byte{2, 1, 1}})
	raw.Bytes = append(append([]byte{}, original.Bytes...), wrong...)
	if _, err := sm9IdentifierData2026(raw); err == nil {
		t.Fatal("integer used as end time accepted")
	}
}
