package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func TestCMSExplicitDigestAndPairing(t *testing.T) {
	rsaCert, rsaPrivate := testRSACertificate(t)
	cases := []struct {
		name          string
		cert, private []byte
		digest        string
	}{
		{"RSA", rsaCert, rsaPrivate, pkcs7.OIDDigestAlgorithmSHA256.String()},
	}
	for _, name := range []string{"ECDSA", "SM2"} {
		var key crypto.Signer
		var err error
		if name == "SM2" {
			key, err = sm2.GenerateKey(rand.Reader)
		} else {
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		if err != nil {
			t.Fatal(err)
		}
		template := &smx509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		cert, err := smx509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		private, err := smx509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		digest := pkcs7.OIDDigestAlgorithmSHA256.String()
		if name == "SM2" {
			digest = pkcs7.OIDDigestAlgorithmSM3.String()
		}
		cases = append(cases, struct {
			name          string
			cert, private []byte
			digest        string
		}{name, cert, private, digest})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, detached := range []bool{false, true} {
				content := []byte("CMS digest and certificate binding")
				result, err := handle(request{Command: "pkcs7Sign", Input: encoded(content), Certificate: encoded(tc.cert), PrivateKey: encoded(tc.private), Detached: detached})
				if err != nil {
					t.Fatal(err)
				}
				raw := requireDecoded(t, requireString(t, result, "signature"), "CMS")
				container, err := pkcs7.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				if len(container.Signers) != 1 || container.Signers[0].DigestAlgorithm.Algorithm.String() != tc.digest {
					t.Fatalf("wrong CMS digest: %+v", container.Signers)
				}
				if detached {
					container.Content = content
				}
				if err = container.Verify(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	_, wrong := testRSACertificate(t)
	result, err := handle(request{Command: "pkcs7Sign", Input: encoded([]byte("mismatch")), Certificate: encoded(rsaCert), PrivateKey: encoded(wrong)})
	if err == nil || result != nil || !strings.Contains(err.Error(), "不匹配") {
		t.Fatalf("mismatched key must fail before emitting a signature: result=%v error=%v", result != nil, err)
	}
}
