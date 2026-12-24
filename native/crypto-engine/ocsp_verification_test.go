package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestOCSPBoundVerification(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := ocspTestCertificate(t, 1, key, nil, nil, true, false, now)
	target := ocspTestCertificate(t, 2, key, issuer, key, false, false, now)
	i := x509.Certificate(*issuer)
	create := func(status int, this, next time.Time, hash crypto.Hash) []byte {
		t.Helper()
		der, e := ocsp.CreateResponse(&i, &i, ocsp.Response{SerialNumber: target.SerialNumber, Status: status, ThisUpdate: this, NextUpdate: next, RevokedAt: this.Add(-time.Minute), IssuerHash: hash}, key)
		if e != nil {
			t.Fatal(e)
		}
		return der
	}
	for _, h := range []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		for _, status := range []int{ocsp.Good, ocsp.Revoked, ocsp.Unknown} {
			der := create(status, now.Add(-time.Minute), now.Add(time.Minute), h)
			result, e := verifyOCSPResponse(der, target.Raw, issuer.Raw, now)
			if e != nil || result["certStatus"] != map[int]string{ocsp.Good: "good", ocsp.Revoked: "revoked", ocsp.Unknown: "unknown"}[status] {
				t.Fatalf("hash=%v status=%d: %v %v", h, status, result, e)
			}
		}
	}
	for _, window := range [][2]time.Time{{now.Add(-48 * time.Hour), {}}, {now.Add(-time.Hour), now.Add(-time.Minute)}, {now.Add(time.Hour), now.Add(2 * time.Hour)}} {
		if _, e := verifyOCSPResponse(create(ocsp.Good, window[0], window[1], crypto.SHA256), target.Raw, issuer.Raw, now); e == nil {
			t.Fatal("invalid freshness accepted")
		}
	}
	der := create(ocsp.Good, now.Add(-time.Minute), now.Add(time.Minute), crypto.SHA256)
	badResponses := map[string]string{}
	for _, mutation := range []string{"duplicate", "issuer-hash", "serial", "single-extra-field"} {
		var envelope ocspAuthEnvelope
		asn1.Unmarshal(der, &envelope)
		var basic ocspAuthBasic
		asn1.Unmarshal(envelope.Response.Bytes, &basic)
		if mutation == "duplicate" {
			basic.Data.Responses = append(basic.Data.Responses, basic.Data.Responses[0])
		} else if mutation == "single-extra-field" {
			b := ocspAppendNullSingleFixture(t, basic.Data.Responses[0].FullBytes)
			basic.Data.Responses[0] = asn1.RawValue{FullBytes: b}
		} else {
			var s ocspBoundSingle
			asn1.Unmarshal(basic.Data.Responses[0].FullBytes, &s)
			if mutation == "serial" {
				s.ID.Serial.SetInt64(999)
			} else {
				s.ID.NameHash[0] ^= 1
			}
			b, _ := asn1.Marshal(s)
			basic.Data.Responses[0] = asn1.RawValue{FullBytes: b}
		}
		basic.Data.Raw = nil
		raw, _ := asn1.Marshal(basic.Data)
		digest := sha256.Sum256(raw)
		sig, e := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if e != nil {
			t.Fatal(e)
		}
		basic.Signature = asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}
		envelope.Response.Bytes, _ = asn1.Marshal(basic)
		bad, _ := asn1.Marshal(envelope)
		badResponses[mutation] = base64.StdEncoding.EncodeToString(bad)
		if mutation == "single-extra-field" {
			// It must be a genuinely authenticated negative fixture: a random
			// signature error would not exercise the SingleResponse boundary.
			if _, authErr := verifyOCSPAuthentication(bad, target.Raw, issuer.Raw, now); authErr != nil {
				t.Fatalf("extra-field fixture did not reach structure checks: %v", authErr)
			}
		}
		if _, e = verifyOCSPResponse(bad, target.Raw, issuer.Raw, now); e == nil {
			t.Fatalf("valid signature hid %s", mutation)
		}
		// ASN.1 decoders may reject the extra member during struct decoding
		// or during the exact-DER check. Both are the SingleResponse boundary;
		// authentication above must still succeed for this signed fixture.
		if mutation == "single-extra-field" && e.Error() != "SingleResponse结构错误" && !strings.Contains(e.Error(), "SingleResponse包含") {
			t.Fatalf("extra-field fixture failed at the wrong boundary: %v", e)
		}
	}
	encode := base64.StdEncoding.EncodeToString
	if fixturePath := os.Getenv("OCSP_TEST_FIXTURE_PATH"); fixturePath != "" {
		// Public short-lived test certificates/responses only; never write keys.
		fixture, marshalErr := json.Marshal(map[string]any{"certificate": encode(target.Raw), "issuerCertificate": encode(issuer.Raw), "input": encode(create(ocsp.Good, now.Add(-time.Minute), now.Add(30*time.Minute), crypto.SHA256)), "badResponses": badResponses})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if writeErr := os.WriteFile(fixturePath, fixture, 0600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	result, e := handle(request{Command: "ocspVerify", Input: encode(der), Certificate: encode(target.Raw), IssuerCertificate: encode(issuer.Raw)})
	if e != nil || result["certIdVerified"] != true {
		t.Fatalf("command: %v %v", result, e)
	}
	if _, e = handle(request{Command: "ocspVerify", Input: encode(der), Certificate: encode(target.Raw)}); e == nil {
		t.Fatal("missing issuer accepted")
	}
}
