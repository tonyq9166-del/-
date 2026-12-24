package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"testing"
)

func pssProfileDER(t *testing.T, v any) []byte {
	t.Helper()
	b, e := asn1.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func pssProfile(t *testing.T, hash crypto.Hash, params bool) ocspPSSParameters {
	t.Helper()
	oid := map[crypto.Hash]asn1.ObjectIdentifier{crypto.SHA256: {2, 16, 840, 1, 101, 3, 4, 2, 1}, crypto.SHA384: {2, 16, 840, 1, 101, 3, 4, 2, 2}, crypto.SHA512: {2, 16, 840, 1, 101, 3, 4, 2, 3}}[hash]
	ai := pkix.AlgorithmIdentifier{Algorithm: oid}
	if params {
		ai.Parameters = asn1.RawValue{FullBytes: asn1.NullBytes}
	}
	return ocspPSSParameters{Hash: ai, MGF: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}, Parameters: asn1.RawValue{FullBytes: pssProfileDER(t, ai)}}, SaltLength: hash.Size(), TrailerField: 1}
}
func pssProfileExtra(t *testing.T, b []byte, tail []byte) []byte {
	t.Helper()
	var raw asn1.RawValue
	rest, e := asn1.Unmarshal(b, &raw)
	if e != nil || len(rest) != 0 {
		t.Fatal(e)
	}
	raw.FullBytes = nil
	raw.Bytes = append(bytes.Clone(raw.Bytes), tail...)
	return pssProfileDER(t, raw)
}
func TestOCSPPSSNativeProfileSignatures(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("OCSP签名原文边界😀\x00\xef\xbb\xbf")
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		for _, nullParams := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/null=%t", hash, nullParams), func(t *testing.T) {
				params := pssProfile(t, hash, nullParams)
				algorithm, err := ocspPSSAlgorithm(pssProfileDER(t, params))
				if err != nil {
					t.Fatal(err)
				}
				want := map[crypto.Hash]x509.SignatureAlgorithm{crypto.SHA256: x509.SHA256WithRSAPSS, crypto.SHA384: x509.SHA384WithRSAPSS, crypto.SHA512: x509.SHA512WithRSAPSS}[hash]
				if algorithm != want {
					t.Fatalf("wrong algorithm: %v", algorithm)
				}
				h := hash.New()
				h.Write(message)
				sum := h.Sum(nil)
				sig, err := rsa.SignPSS(rand.Reader, key, hash, sum, &rsa.PSSOptions{SaltLength: hash.Size()})
				if err != nil {
					t.Fatal(err)
				}
				cert := &x509.Certificate{PublicKey: &key.PublicKey}
				if err = cert.CheckSignature(algorithm, message, sig); err != nil {
					t.Fatal("real PSS signature rejected", err)
				}
				altered := bytes.Clone(message)
				altered[0] ^= 1
				if cert.CheckSignature(algorithm, altered, sig) == nil {
					t.Fatal("modified signed bytes accepted")
				}
				wrongSalt, err := rsa.SignPSS(rand.Reader, key, hash, sum, &rsa.PSSOptions{SaltLength: 1})
				if err != nil {
					t.Fatal(err)
				}
				if cert.CheckSignature(algorithm, message, wrongSalt) == nil {
					t.Fatal("unsupported salt accepted")
				}
				classical, err := rsa.SignPKCS1v15(rand.Reader, key, hash, sum)
				if err != nil {
					t.Fatal(err)
				}
				if cert.CheckSignature(algorithm, message, classical) == nil {
					t.Fatal("PSS silently became PKCS1 v1.5")
				}
			})
		}
	}
}
func TestOCSPPSSRejectsUninterpretedParameters(t *testing.T) {
	good := pssProfile(t, crypto.SHA256, true)
	goodDER := pssProfileDER(t, good)
	cases := map[string][]byte{"empty": {}, "null": asn1.NullBytes, "trailing": append(bytes.Clone(goodDER), 5, 0), "extra-sequence-field": pssProfileExtra(t, goodDER, asn1.NullBytes)}
	modify := func(name string, fn func(*ocspPSSParameters)) {
		p := pssProfile(t, crypto.SHA256, true)
		fn(&p)
		cases[name] = pssProfileDER(t, p)
	}
	modify("salt-too-small", func(p *ocspPSSParameters) { p.SaltLength = 31 })
	modify("salt-negative", func(p *ocspPSSParameters) { p.SaltLength = -1 })
	modify("salt-too-large", func(p *ocspPSSParameters) { p.SaltLength = 33 })
	modify("trailer", func(p *ocspPSSParameters) { p.TrailerField = 2 })
	modify("non-MGF1", func(p *ocspPSSParameters) { p.MGF.Algorithm = asn1.ObjectIdentifier{1, 2, 3} })
	modify("MGF-digest-mismatch", func(p *ocspPSSParameters) {
		p.MGF.Parameters.FullBytes = pssProfileDER(t, pssProfile(t, crypto.SHA384, true).Hash)
	})
	modify("message-hash-params", func(p *ocspPSSParameters) { p.Hash.Parameters = asn1.RawValue{FullBytes: []byte{4, 1, 0}} })
	modify("MGF-hash-params", func(p *ocspPSSParameters) {
		a := p.Hash
		a.Parameters = asn1.RawValue{FullBytes: []byte{48, 0}}
		p.MGF.Parameters.FullBytes = pssProfileDER(t, a)
	})
	modify("MGF-extra-field", func(p *ocspPSSParameters) {
		p.MGF.Parameters.FullBytes = pssProfileExtra(t, p.MGF.Parameters.FullBytes, asn1.NullBytes)
	})
	modify("MGF-trailing", func(p *ocspPSSParameters) {
		p.MGF.Parameters.FullBytes = append(bytes.Clone(p.MGF.Parameters.FullBytes), 5, 0)
	})
	modify("unknown-hash", func(p *ocspPSSParameters) {
		p.Hash.Algorithm = asn1.ObjectIdentifier{1, 2, 3}
		p.MGF.Parameters.FullBytes = pssProfileDER(t, p.Hash)
	})
	// Explicitly encoding DEFAULT trailerField=1 is not canonical DER.
	cases["explicit-default-trailer"] = pssProfileExtra(t, goodDER, []byte{0xa3, 3, 2, 1, 1})
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if a, err := ocspPSSAlgorithm(b); err == nil || a != 0 {
				t.Fatalf("invalid parameters returned %v: %x", a, b)
			}
		})
	}
}
func TestOCSPPSSAbsentAndNullHashParametersEquivalent(t *testing.T) {
	// HASH/MGF hash AlgorithmIdentifier allows absent or NULL, independently.
	// This rule must not be confused with the PQC signature absent-only rule.
	for _, hNull := range []bool{false, true} {
		for _, mNull := range []bool{false, true} {
			p := pssProfile(t, crypto.SHA256, hNull)
			p.MGF.Parameters.FullBytes = pssProfileDER(t, pssProfile(t, crypto.SHA256, mNull).Hash)
			if _, err := ocspPSSAlgorithm(pssProfileDER(t, p)); err != nil {
				t.Fatal(err)
			}
		}
	}
}
