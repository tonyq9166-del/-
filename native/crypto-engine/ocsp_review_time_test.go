package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestOCSPExplicitReviewTimeCommand(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	issuer := ocspTestCertificate(t, 1, key, nil, nil, true, false, now)
	target := ocspTestCertificate(t, 2, key, issuer, key, false, false, now)
	i := x509.Certificate(*issuer)
	response, err := ocsp.CreateResponse(&i, &i, ocsp.Response{SerialNumber: target.SerialNumber, Status: ocsp.Good, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute), IssuerHash: crypto.SHA256}, key)
	if err != nil { t.Fatal(err) }
	req := request{Input: base64.StdEncoding.EncodeToString(response), Certificate: base64.StdEncoding.EncodeToString(target.Raw), IssuerCertificate: base64.StdEncoding.EncodeToString(issuer.Raw), VerificationTime: now.Format(time.RFC3339)}
	r, err := handleOCSPVerify(req)
	if err != nil || r["verificationTime"] != req.VerificationTime || r["certIdVerified"] != true || r["clockSkewSeconds"] != 300 || r["absentNextUpdateMaxAgeSeconds"] != 86400 { t.Fatalf("explicit review: %v %v", r, err) }
	for _, at := range []string{now.Add(10*time.Minute).Format(time.RFC3339), "2026-02-30T00:00:00Z", "2026-10-23T00:00:00", "not-a-time"} {
		req.VerificationTime = at
		if _, err := handleOCSPVerify(req); err == nil { t.Fatalf("invalid or expired review accepted: %s", at) }
	}
	req.VerificationTime = ""
	if r, err := handleOCSPVerify(req); err != nil || r["signatureVerified"] != true { t.Fatalf("default behavior changed: %v %v", r, err) }
	req.VerificationTime = now.Format(time.RFC3339)
	response[len(response)-1] ^= 1; req.Input = base64.StdEncoding.EncodeToString(response)
	if _, err := handleOCSPVerify(req); err == nil { t.Fatal("changed signature accepted at explicit time") }
}
