package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestOCSPPSSProfiles(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := ocspTestCertificate(t, 1, key, nil, nil, true, false, now)
	target := ocspTestCertificate(t, 2, key, issuer, key, false, false, now)
	i := x509.Certificate(*issuer)
	seed, err := ocsp.CreateResponse(&i, &i, ocsp.Response{SerialNumber: target.SerialNumber, Status: ocsp.Good, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, key)
	if err != nil {
		t.Fatal(err)
	}
	for index, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		t.Run(h.String(), func(t *testing.T) {
			var envelope ocspAuthEnvelope
			asn1.Unmarshal(seed, &envelope)
			var basic ocspAuthBasic
			asn1.Unmarshal(envelope.Response.Bytes, &basic)
			hashAI := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, index + 1}, Parameters: asn1.RawValue{FullBytes: asn1.NullBytes}}
			hashDER, _ := asn1.Marshal(hashAI)
			parameters := ocspPSSParameters{Hash: hashAI, MGF: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}, Parameters: asn1.RawValue{FullBytes: hashDER}}, SaltLength: h.Size(), TrailerField: 1}
			pDER, _ := asn1.Marshal(parameters)
			basic.Algorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, Parameters: asn1.RawValue{FullBytes: pDER}}
			digest := h.New()
			digest.Write(basic.Data.Raw)
			sig, e := rsa.SignPSS(rand.Reader, key, h, digest.Sum(nil), &rsa.PSSOptions{SaltLength: h.Size()})
			if e != nil {
				t.Fatal(e)
			}
			basic.Signature = asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}
			encode := func() []byte {
				b, e := asn1.Marshal(basic)
				if e != nil {
					t.Fatal(e)
				}
				envelope.Response.Bytes = b
				b, e = asn1.Marshal(envelope)
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			result, e := verifyOCSPResponse(encode(), target.Raw, issuer.Raw, now)
			if e != nil || result["certStatus"] != "good" {
				t.Fatalf("%v %v", result, e)
			}
			for _, mutation := range []string{"salt", "mgf", "trailer", "trailing", "missing"} {
				p := parameters
				switch mutation {
				case "salt":
					p.SaltLength++
				case "mgf":
					p.MGF.Algorithm = asn1.ObjectIdentifier{1, 2, 3}
				case "trailer":
					p.TrailerField = 2
				}
				bad, _ := asn1.Marshal(p)
				if mutation == "trailing" {
					bad = append(bad, 0)
				}
				if mutation == "missing" {
					bad = nil
				}
				basic.Algorithm.Parameters = asn1.RawValue{FullBytes: bad}
				if _, e = verifyOCSPResponse(encode(), target.Raw, issuer.Raw, now); e == nil {
					t.Fatal("accepted " + mutation)
				}
			}
			basic.Algorithm.Parameters = asn1.RawValue{FullBytes: pDER}
			basic.Signature.Bytes[0] ^= 1
			if _, e = verifyOCSPResponse(encode(), target.Raw, issuer.Raw, now); e == nil {
				t.Fatal("accepted tampered PSS signature")
			}
		})
	}
}
