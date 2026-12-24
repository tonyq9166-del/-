package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
	"math/big"
	"testing"
	"time"
)

func TestSM2AuthEnvelope2026(t *testing.T) {
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &smx509.Certificate{SerialNumber: big.NewInt(9926), Subject: pkix.Name{CommonName: "EPHEMERAL AUTH TEST"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := smx509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"GCM", "CCM"} {
		for _, attrs := range []bool{false, true} {
			for _, plain := range [][]byte{nil, []byte("鉴别数字信封 original data"), bytes.Repeat([]byte{5}, 257)} {
				der, err := sealSM2Auth2026(plain, cert, mode, attrs)
				if err != nil {
					t.Fatal(err)
				}
				result, err := openSM2Auth2026(der, cert, key)
				if err != nil || !bytes.Equal(plain, result) {
					t.Fatalf("%s attrs=%v: %v", mode, attrs, err)
				}
				var outer auth2026Wrapper
				asn1.Unmarshal(der, &outer)
				var original auth2026Body
				asn1.Unmarshal(outer.Content.Bytes, &original)
				if original.Version != 1 || original.Recipients[0].Version != 1 {
					t.Fatal("versions")
				}
				expected := sm4GCMOID2026
				if mode == "CCM" {
					expected = sm4CCMOID2026
				}
				if !original.Content.Algorithm.Algorithm.Equal(expected) {
					t.Fatal("OID")
				}
				for _, change := range []func(*auth2026Body){
					func(b *auth2026Body) { b.MAC[0] ^= 1 },
					func(b *auth2026Body) {
						if len(b.Content.Encrypted) > 0 {
							b.Content.Encrypted[0] ^= 1
						} else {
							b.Content.Encrypted = []byte{1}
						}
					},
					func(b *auth2026Body) {
						var p auth2026Parameters
						asn1.Unmarshal(b.Content.Algorithm.Parameters.FullBytes, &p)
						p.Nonce[0] ^= 1
						raw, _ := asn1.Marshal(p)
						b.Content.Algorithm.Parameters = pkix.AlgorithmIdentifier{Parameters: asn1.RawValue{FullBytes: raw}}.Parameters
					},
					func(b *auth2026Body) { b.Version = 2 },
					func(b *auth2026Body) { b.Recipients[0].Key[8] ^= 1 },
					func(b *auth2026Body) {
						b.Content.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 104, 8}
					},
					func(b *auth2026Body) {
						if len(b.Attributes) > 0 {
							b.Attributes[0].Type = asn1.ObjectIdentifier{1, 2, 3}
						} else {
							b.MAC = b.MAC[:8]
						}
					},
				} {
					var b auth2026Body
					asn1.Unmarshal(outer.Content.Bytes, &b)
					change(&b)
					inner, _ := asn1.Marshal(b)
					bad, _ := asn1.Marshal(auth2026Wrapper{Type: sm2AuthOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
					result, err := openSM2Auth2026(bad, cert, key)
					if err == nil || result != nil {
						t.Fatal("tampered envelope released plaintext")
					}
				}
			}
		}
	}
	wrong, _ := sm2.GenerateKey(rand.Reader)
	der, _ := sealSM2Auth2026([]byte("x"), cert, "GCM", true)
	if result, err := openSM2Auth2026(der, cert, wrong); err == nil || result != nil {
		t.Fatal("wrong key accepted")
	}
}
