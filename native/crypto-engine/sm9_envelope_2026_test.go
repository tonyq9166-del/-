package main

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"github.com/emmansun/gmsm/sm9"
	"testing"
	"time"
)

func TestSM9Envelope2026(t *testing.T) {
	master, err := sm9.GenerateEncryptMasterKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := []byte("bob@example.com")
	user, err := master.GenerateUserKey(uid, 3)
	if err != nil {
		t.Fatal(err)
	}
	identifier, err := defaultSM9Identifier2026(uid, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range [][]byte{[]byte{}, []byte("SM9数字信封"), bytes.Repeat([]byte{0x5a}, 16), bytes.Repeat([]byte{0x5a}, 257)} {
		der, err := createSM9Envelope2026(plain, identifier, master.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		result, err := openSM9Envelope2026(der, uid, user)
		if err != nil || !bytes.Equal(result, plain) {
			t.Fatalf("%d bytes: %v", len(plain), err)
		}
		var outer auth2026Wrapper
		asn1.Unmarshal(der, &outer)
		var body sm9Envelope2026
		asn1.Unmarshal(outer.Content.Bytes, &body)
		if body.Version != 2 || body.Recipients[0].Version != 2 || !outer.Type.Equal(sm9EnvelopeOID2026) || !body.Recipients[0].Algorithm.Algorithm.Equal(sm9WrapOID2026) {
			t.Fatal("wrong version or OID")
		}
		if _, err := openSM9Envelope2026(der, []byte("other"), user); err == nil {
			t.Fatal("wrong recipient accepted")
		}
		rewrite := func(b sm9Envelope2026) []byte {
			inner, e := asn1.Marshal(b)
			if e != nil {
				t.Fatal(e)
			}
			v, e := asn1.Marshal(auth2026Wrapper{Type: sm9EnvelopeOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
			if e != nil {
				t.Fatal(e)
			}
			return v
		}
		for _, mutate := range []func(*sm9Envelope2026){
			func(b *sm9Envelope2026) { b.Version = 1 },
			func(b *sm9Envelope2026) { b.Recipients = append(b.Recipients, b.Recipients[0]) },
			func(b *sm9Envelope2026) { b.Content.Encrypted = b.Content.Encrypted[:3] },
			func(b *sm9Envelope2026) { b.Recipients[0].EncryptedKey = asn1.RawValue{FullBytes: []byte{3, 1, 0}} },
		} {
			var bad sm9Envelope2026
			asn1.Unmarshal(outer.Content.Bytes, &bad)
			mutate(&bad)
			if value, e := openSM9Envelope2026(rewrite(bad), uid, user); e == nil || value != nil {
				t.Fatal("malformed envelope accepted")
			}
		}
		// Demonstrate the exact non-authenticated boundary: an IV bit flip changes
		// first-block plaintext without invalidating padding for a multi-block input.
		if len(plain) > 16 {
			var iv []byte
			asn1.Unmarshal(body.Content.Algorithm.Parameters.FullBytes, &iv)
			iv[0] ^= 1
			ivDER, _ := asn1.Marshal(iv)
			body.Content.Algorithm.Parameters = asn1.RawValue{FullBytes: ivDER}
			changed, e := openSM9Envelope2026(rewrite(body), uid, user)
			if e != nil || bytes.Equal(changed, plain) || changed[0] != plain[0]^1 {
				t.Fatal("CBC integrity boundary test failed")
			}
		}
	}
}

func TestSM9AuthEnvelope2026(t *testing.T) {
	master, err := sm9.GenerateEncryptMasterKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := []byte("bob@example.com")
	user, err := master.GenerateUserKey(uid, 3)
	if err != nil {
		t.Fatal(err)
	}
	identifier, err := defaultSM9Identifier2026(uid, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"GCM", "CCM"} {
		for _, plain := range [][]byte{[]byte{}, []byte("鉴别信封"), bytes.Repeat([]byte{0xa5}, 257)} {
			der, err := createSM9AuthEnvelope2026(plain, identifier, master.PublicKey(), mode)
			if err != nil {
				t.Fatal(err)
			}
			result, err := openSM9AuthEnvelope2026(der, uid, user)
			if err != nil || !bytes.Equal(result, plain) {
				t.Fatalf("%s: %v", mode, err)
			}
			var outer auth2026Wrapper
			asn1.Unmarshal(der, &outer)
			for _, mutate := range []func(*sm9AuthEnvelope2026){
				func(b *sm9AuthEnvelope2026) { b.MAC[0] ^= 1 },
				func(b *sm9AuthEnvelope2026) { b.Content.Encrypted = append(b.Content.Encrypted, 0) },
				func(b *sm9AuthEnvelope2026) { b.Attributes[0].Type = asn1.ObjectIdentifier{1, 2, 3} },
				func(b *sm9AuthEnvelope2026) { b.Recipients = append(b.Recipients, b.Recipients[0]) },
				func(b *sm9AuthEnvelope2026) { b.Content.Algorithm.Algorithm = sm4CBCOID2026 },
			} {
				var body sm9AuthEnvelope2026
				asn1.Unmarshal(outer.Content.Bytes, &body)
				mutate(&body)
				inner, _ := asn1.Marshal(body)
				bad, _ := asn1.Marshal(auth2026Wrapper{Type: sm9AuthEnvelopeOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
				if value, e := openSM9AuthEnvelope2026(bad, uid, user); e == nil || value != nil {
					t.Fatal("tampering released plaintext")
				}
			}
		}
	}
}

func TestSM9CipherContentKeys2026(t *testing.T) {
	master, err := sm9.GenerateEncryptMasterKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := []byte("recipient")
	user, err := master.GenerateUserKey(uid, 3)
	if err != nil {
		t.Fatal(err)
	}
	identifier, _ := defaultSM9Identifier2026(uid, time.Now())
	var id asn1.RawValue
	asn1.Unmarshal(identifier, &id)
	key := bytes.Repeat([]byte{0x42}, 16)
	options := []sm9.EncrypterOpts{sm9.DefaultEncrypterOpts, sm9.SM4ECBEncrypterOpts, sm9.SM4CBCEncrypterOpts, sm9.SM4CFBEncrypterOpts, sm9.SM4OFBEncrypterOpts}
	for suffix, option := range options {
		sealed, err := sm9.EncryptASN1(rand.Reader, master.PublicKey(), uid, 3, key, option)
		if err != nil {
			t.Fatal(err)
		}
		var raw asn1.RawValue
		asn1.Unmarshal(sealed, &raw)
		r := sm9Recipient2026{Version: 2, Identifier: id, EncryptedKey: raw}
		r.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 503, suffix}
		result, err := sm9UnwrapRecipient2026([]sm9Recipient2026{r}, uid, user)
		if err != nil || !bytes.Equal(result, key) {
			t.Fatalf("mode %d: %v", suffix, err)
		}
		// Exercise the complete outer container as well as the key reader:
		// replace its KEM capsule with an SM9Cipher carrying the same CEK.
		for _, mode := range []string{"CBC", "GCM", "CCM"} {
			plain := []byte("SM9Cipher complete envelope")
			var der []byte
			if mode == "CBC" {
				der, err = createSM9Envelope2026(plain, identifier, master.PublicKey())
			} else {
				der, err = createSM9AuthEnvelope2026(plain, identifier, master.PublicKey(), mode)
			}
			if err != nil {
				t.Fatal(err)
			}
			var outer auth2026Wrapper
			asn1.Unmarshal(der, &outer)
			var body sm9Envelope2026
			var auth sm9AuthEnvelope2026
			var recipients []sm9Recipient2026
			if mode == "CBC" {
				asn1.Unmarshal(outer.Content.Bytes, &body)
				recipients = body.Recipients
			} else {
				asn1.Unmarshal(outer.Content.Bytes, &auth)
				recipients = auth.Recipients
			}
			cek, e := sm9UnwrapRecipient2026(recipients, uid, user)
			if e != nil {
				t.Fatal(e)
			}
			cipherKey, e := sm9.EncryptASN1(rand.Reader, master.PublicKey(), uid, 3, cek, option)
			clear(cek)
			if e != nil {
				t.Fatal(e)
			}
			for _, tamper := range []bool{false, true} {
				encoded := bytes.Clone(cipherKey)
				if tamper {
					encoded[len(encoded)-1] ^= 1
				}
				asn1.Unmarshal(encoded, &recipients[0].EncryptedKey)
				recipients[0].Algorithm = r.Algorithm
				var inner []byte
				if mode == "CBC" {
					inner, e = asn1.Marshal(body)
				} else {
					inner, e = asn1.Marshal(auth)
				}
				if e != nil {
					t.Fatal(e)
				}
				outer.Content = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}
				updated, e := asn1.Marshal(outer)
				if e != nil {
					t.Fatal(e)
				}
				var decoded []byte
				if mode == "CBC" {
					decoded, e = openSM9Envelope2026(updated, uid, user)
				} else {
					decoded, e = openSM9AuthEnvelope2026(updated, uid, user)
				}
				if tamper {
					if e == nil || decoded != nil {
						t.Fatalf("%s/%d tampered key released plaintext", mode, suffix)
					}
				} else if e != nil || !bytes.Equal(decoded, plain) {
					t.Fatalf("%s/%d complete container: %v", mode, suffix, e)
				}
			}
		}
		r.Algorithm.Algorithm = sm9WrapOID2026
		if _, err = sm9UnwrapRecipient2026([]sm9Recipient2026{r}, uid, user); err == nil {
			t.Fatal("encryption mislabeled key wrapping accepted")
		}
	}
	r, key, err := sm9WrapRecipient2026(identifier, master.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !r.Algorithm.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302, 4}) {
		t.Fatal("new wrapping OID wrong")
	}
	r.Algorithm.Algorithm = sm9LegacyWrapOID
	result, err := sm9UnwrapRecipient2026([]sm9Recipient2026{r}, uid, user)
	if err != nil || !bytes.Equal(result, key) {
		t.Fatal("legacy KeyBlob1 compatibility failed")
	}
}
