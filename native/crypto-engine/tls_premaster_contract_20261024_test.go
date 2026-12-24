package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

// The same decryption operation accepts an explicitly named TCP purpose.
// This is command-boundary coverage, not TLS transcript/Finished evidence.
func TestTCPPrivatePremasterPurpose(t *testing.T) {
	a := cmsPDFTestIdentity(t)
	for _, tc := range []struct {
		purpose, context string
		prefix           []byte
	}{
		{"tls-premaster", "0303", []byte{3, 3}},
		{"tlcp-premaster", "0101", []byte{1, 1}},
	} {
		t.Run(tc.purpose, func(t *testing.T) {
			plain := append(append([]byte{}, tc.prefix...), bytes.Repeat([]byte{0x3a}, 46)...)
			ct, err := rsa.EncryptPKCS1v15(rand.Reader, &a.key.PublicKey, plain)
			if err != nil {
				t.Fatal(err)
			}
			r := request{ParameterSet: "RSA", Purpose: tc.purpose, Context: tc.context, Certificate: encoded(a.certDER), PrivateKey: encoded(a.keyDER), Ciphertext: encoded(ct)}
			out, err := handleDatagramPremaster(r)
			if err != nil || out["output"] != encoded(plain) || out["sessionAuthenticated"] != false || out["trustChecked"] != false {
				t.Fatal("TCP explicit purpose failed", err)
			}
			for _, mutate := range []func(*request){func(r *request) { r.Context = "0304" }, func(r *request) { r.Purpose = "tls13-premaster" }, func(r *request) { r.ParameterSet = "ECDHE" }, func(r *request) { r.Context = "0301" }} {
				bad := r
				mutate(&bad)
				if out, err := handleDatagramPremaster(bad); err == nil || out != nil {
					t.Fatal("invalid TCP recovery returned candidate")
				}
			}
		})
	}
}
