package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestCMSContentSourceCannotInventOrReplaceEmbeddedMessage(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(74), Subject: pkix.Name{CommonName: "cms-source.local"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, detached := range []bool{false, true} {
		signed, err := invokeInputContract(t, map[string]any{"command": "pkcs7Sign", "certificate": encoded(cert), "privateKey": encoded(private), "input": "", "detached": detached})
		if err != nil {
			t.Fatal(err)
		}
		verify := map[string]any{"command": "pkcs7Verify", "signature": requireString(t, signed, "signature"), "detached": false}
		result, err := invokeInputContract(t, verify)
		if detached {
			if err == nil || result != nil {
				t.Fatal("absent eContent accepted as attached empty content")
			}
		} else if err != nil || result["verified"] != true {
			t.Fatalf("explicit empty eContent rejected: %v %v", result, err)
		}
		verify["detached"] = true
		verify["input"] = ""
		result, err = invokeInputContract(t, verify)
		if err != nil || result["verified"] != true {
			t.Fatalf("explicit matching external empty: %v %v", result, err)
		}
		verify["input"] = "QQ=="
		result, err = invokeInputContract(t, verify)
		if err == nil && result["verified"] == true {
			t.Fatal("external message replaced protected empty content")
		}
	}
}
