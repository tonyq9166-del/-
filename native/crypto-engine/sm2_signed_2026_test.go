package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/smx509"
)

func TestSM2Signed2026Core(t *testing.T) {
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &smx509.Certificate{SerialNumber: big.NewInt(926), Subject: pkix.Name{CommonName: "EPHEMERAL TEST ONLY"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := smx509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := smx509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	commandResult, err := handle(request{Command: "pkcs7Sign", ParameterSet: "sm2-2026", Input: encoded([]byte("command")), Certificate: encoded(certDER), PrivateKey: encoded(privateDER)})
	if err != nil {
		t.Fatal(err)
	}
	commandDER := requireDecoded(t, requireString(t, commandResult, "signature"), "signature")
	verified, err := handle(request{Command: "pkcs7Verify", Signature: encoded(commandDER)})
	if err != nil || !requireBool(t, verified, "verified") {
		t.Fatal("command verification failed", err)
	}
	if _, err = handle(request{Command: "pkcs7Sign", ParameterSet: "unknown"}); err == nil {
		t.Fatal("unknown profile accepted")
	}
	for _, detached := range []bool{false, true} {
		message := []byte("SM2 2026 signed attributes 原文")
		der, err := sm2Signed2026(message, cert, key, detached)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := pkcs7.Parse(der)
		if err != nil {
			t.Fatal(err)
		}
		if len(parsed.Signers) != 1 || parsed.Signers[0].Version != 2 {
			t.Fatal("wrong signer version")
		}
		s := parsed.Signers[0]
		if !s.DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSM3) || !s.DigestEncryptionAlgorithm.Algorithm.Equal(pkcs7.OIDDigestEncryptionAlgorithmSM2) {
			t.Fatal("wrong algorithms")
		}
		if detached {
			if len(parsed.Content) != 0 {
				t.Fatal("detached content present")
			}
			parsed.Content = message
		} else if !bytes.Equal(parsed.Content, message) {
			t.Fatal("content mismatch")
		}
		if err = parsed.Verify(); err != nil {
			t.Fatal(err)
		}
		// Independently reconstruct the DER SET from the exposed attributes and
		// call the SM2 primitive; do not use PKCS7 Verify for this assertion.
		attrs, err := asn1.MarshalWithParams(s.AuthenticatedAttributes, "set")
		if err != nil {
			t.Fatal(err)
		}
		if !sm2.VerifyASN1WithSM2(&key.PublicKey, nil, attrs, s.EncryptedDigest) {
			t.Fatal("raw SM2 attribute signature failed")
		}
		attrs[len(attrs)-1] ^= 1
		if sm2.VerifyASN1WithSM2(&key.PublicKey, nil, attrs, s.EncryptedDigest) {
			t.Fatal("modified attributes accepted")
		}
		expected := sm3.Sum(message)
		found := false
		for _, a := range s.AuthenticatedAttributes {
			if a.Type.Equal(pkcs7.OIDAttributeMessageDigest) {
				var digest []byte
				if _, err = asn1.Unmarshal(a.Value.Bytes, &digest); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(digest, expected[:]) {
					t.Fatal("content digest mismatch")
				}
				found = true
			}
		}
		if !found {
			t.Fatal("missing messageDigest")
		}
		parsed.Content = []byte("modified")
		if parsed.Verify() == nil {
			t.Fatal("modified content accepted")
		}
		if _, err = sm2GeneratedSignerVersion(der); err == nil {
			t.Fatal("must not rewrite received version2")
		}
	}
	wrong, _ := sm2.GenerateKey(rand.Reader)
	if _, err = sm2Signed2026([]byte("x"), cert, wrong, false); err == nil {
		t.Fatal("wrong private key accepted")
	}
	legacy, err := pkcs7.NewSignedData([]byte("legacy"))
	if err != nil {
		t.Fatal(err)
	}
	legacy.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSM3)
	if err = legacy.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	legacyDER, err := legacy.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sm2GeneratedSignerVersion(legacyDER); err == nil {
		t.Fatal("generic CMS was rewritten")
	}
}
