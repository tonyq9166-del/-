package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
	"golang.org/x/crypto/ocsp"
)

func ocspTestCertificate(t *testing.T, serial int64, key crypto.Signer, parent *smx509.Certificate, parentKey crypto.Signer, ca, eku bool, now time.Time) *smx509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: big.NewInt(serial).String()}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	if eku {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	}
	var p any = parent
	if parent == nil {
		p = template
		parentKey = key
	}
	der, err := smx509.CreateCertificate(rand.Reader, template, p, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOCSPAuthenticationIndependentEncoder(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, kind := range []string{"RSA", "ECDSA"} {
		t.Run(kind, func(t *testing.T) {
			var key crypto.Signer
			var err error
			if kind == "RSA" {
				key, err = rsa.GenerateKey(rand.Reader, 2048)
			} else {
				key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			}
			if err != nil {
				t.Fatal(err)
			}
			issuer := ocspTestCertificate(t, 1, key, nil, nil, true, false, now)
			target := ocspTestCertificate(t, 2, key, issuer, key, false, false, now)
			for _, mode := range []string{"issuer", "delegated", "no-eku"} {
				t.Run(mode, func(t *testing.T) {
					signer := issuer
					if mode != "issuer" {
						signer = ocspTestCertificate(t, 3, key, issuer, key, false, mode == "delegated", now)
					}
					i, s := x509.Certificate(*issuer), x509.Certificate(*signer)
					der, err := ocsp.CreateResponse(&i, &s, ocsp.Response{SerialNumber: target.SerialNumber, Status: ocsp.Good, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute), Certificate: &s}, key)
					if err != nil {
						t.Fatal(err)
					}
					result, err := verifyOCSPAuthentication(der, target.Raw, issuer.Raw, now)
					if mode == "no-eku" {
						if err == nil {
							t.Fatal("accepted unauthorized responder")
						}
						return
					}
					if err != nil || !result.SignatureVerified || !result.ResponderAuthorized {
						t.Fatalf("%+v %v", result, err)
					}
					if _, err = verifyOCSPAuthentication(der, target.Raw, issuer.Raw, now.Add(2*time.Hour)); err == nil {
						t.Fatal("expired responder accepted")
					}
					if _, err = verifyOCSPAuthentication(append(der, 0), target.Raw, issuer.Raw, now); err == nil {
						t.Fatal("trailing data accepted")
					}
					var envelope ocspAuthEnvelope
					asn1.Unmarshal(der, &envelope)
					var basic ocspAuthBasic
					asn1.Unmarshal(envelope.Response.Bytes, &basic)
					basic.Signature.Bytes[0] ^= 1
					envelope.Response.Bytes, _ = asn1.Marshal(basic)
					bad, _ := asn1.Marshal(envelope)
					if _, err = verifyOCSPAuthentication(bad, target.Raw, issuer.Raw, now); err == nil {
						t.Fatal("tampered signature accepted")
					}
				})
			}
		})
	}
}

func TestOCSPAuthenticationSM2AndResponderBinding(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := ocspTestCertificate(t, 1, key, nil, nil, true, false, now)
	target := ocspTestCertificate(t, 2, key, issuer, key, false, false, now)
	data := ocspAuthData{Responder: asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: issuer.RawSubject}, ProducedAt: now, Responses: []asn1.RawValue{{FullBytes: []byte{48, 0}}}}
	// This is an authentication-layer fixture only: SingleResponse fields are
	// deliberately not asserted by this layer and are tested by CertID parsing.
	sign := func(data ocspAuthData, algorithm asn1.ObjectIdentifier) []byte {
		t.Helper()
		data.Raw = nil
		raw, e := asn1.Marshal(data)
		if e != nil {
			t.Fatal(e)
		}
		sig, e := key.Sign(rand.Reader, raw, sm2.NewSM2SignerOption(true, nil))
		if e != nil {
			t.Fatal(e)
		}
		basic := ocspAuthBasic{Data: data, Algorithm: pkix.AlgorithmIdentifier{Algorithm: algorithm}, Signature: asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}}
		body, e := asn1.Marshal(basic)
		if e != nil {
			t.Fatal(e)
		}
		var envelope ocspAuthEnvelope
		envelope.Response.Type = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
		envelope.Response.Bytes = body
		der, e := asn1.Marshal(envelope)
		if e != nil {
			t.Fatal(e)
		}
		return der
	}
	algorithm := asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 501}
	result, err := verifyOCSPAuthentication(sign(data, algorithm), target.Raw, issuer.Raw, now)
	if err != nil || !result.SignatureVerified {
		t.Fatalf("%+v %v", result, err)
	}
	publicBits, err := ocspPublicBits(issuer)
	if err != nil {
		t.Fatal(err)
	}
	keyHash := sha1.Sum(publicBits)
	keyHashDER, _ := asn1.Marshal(keyHash[:])
	data.Responder = asn1.RawValue{Class: 2, Tag: 2, IsCompound: true, Bytes: keyHashDER}
	if _, err = verifyOCSPAuthentication(sign(data, algorithm), target.Raw, issuer.Raw, now); err != nil {
		t.Fatal(err)
	}
	data.Responder.Bytes = append([]byte(nil), keyHashDER...)
	data.Responder.Bytes[len(keyHashDER)-1] ^= 1
	if _, err = verifyOCSPAuthentication(sign(data, algorithm), target.Raw, issuer.Raw, now); err == nil {
		t.Fatal("wrong responder key hash accepted")
	}
	data.Responder = asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: issuer.RawSubject}
	data.Responder.Bytes = target.RawSubject
	if _, err = verifyOCSPAuthentication(sign(data, algorithm), target.Raw, issuer.Raw, now); err == nil {
		t.Fatal("wrong responder identity accepted")
	}
	data.Responder.Bytes = issuer.RawSubject
	data.Extensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
	if _, err = verifyOCSPAuthentication(sign(data, algorithm), target.Raw, issuer.Raw, now); err == nil {
		t.Fatal("unknown critical extension accepted")
	}
}
