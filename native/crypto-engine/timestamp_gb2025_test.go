package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/smx509"
)

func timestamp2025Fixture(t *testing.T) (map[string]any, *sm2.PrivateKey, *smx509.Certificate, []byte) {
	t.Helper()
	message := []byte("PUBLIC TEST ONLY GB/T20520 v2 binding")
	h := sm3.Sum(message)
	now := time.Now().UTC().Truncate(time.Second)
	tst := std03Marshal(t, struct {
		Version int
		Policy  asn1.ObjectIdentifier
		Imprint struct {
			Algorithm pkix.AlgorithmIdentifier
			Digest    []byte
		}
		Serial *big.Int
		Time   time.Time `asn1:"generalized"`
		Nonce  *big.Int
	}{2, asn1.ObjectIdentifier{1, 2, 3, 4, 5}, struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}{pkix.AlgorithmIdentifier{Algorithm: sm9DigestOID2026}, h[:]}, big.NewInt(20251024), now, big.NewInt(777)})
	key, e := sm2.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	eku := std03Marshal(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	template := &smx509.Certificate{SerialNumber: big.NewInt(20251024), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY GB Timestamp TSA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: smx509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}}
	der, e := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := smx509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	certHash := sha256.Sum256(der)
	ess := struct{ Certs []struct{ Hash []byte } }{[]struct{ Hash []byte }{{certHash[:]}}}
	sd, e := pkcs7.NewSMSignedData(tst)
	if e != nil {
		t.Fatal(e)
	}
	if e = sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}, Value: ess}}}); e != nil {
		t.Fatal(e)
	}
	token, e := sd.Finish()
	if e != nil {
		t.Fatal(e)
	}
	inner, e := openContentInfo2026(token, pkcs7.SM2OIDSignedData)
	if e != nil {
		t.Fatal(e)
	}
	var body sm2SignedBody2026
	if e = strictDER2026(inner, &body, "test SM2 token"); e != nil {
		t.Fatal(e)
	}
	body.Signers[0].Version = 2
	token, e = wrapContentInfo2026(pkcs7.SM2OIDSignedData, body)
	if e != nil {
		t.Fatal(e)
	}
	// SM9 has a genuine Identifier signer and master public key, not an
	// invented X.509 certificate decoded from public-parameter metadata.
	master, e := sm9.GenerateSignMasterKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	uid := []byte("PUBLIC_TEST_ONLY_SM9_TSA")
	user, e := master.GenerateUserKey(uid, 1)
	if e != nil {
		t.Fatal(e)
	}
	id, e := defaultSM9Identifier2026(uid, now)
	if e != nil {
		t.Fatal(e)
	}
	md := sm3.Sum(tst)
	attrs := []auth2026Attribute{{Type: timestampContentAttributeOID2025, Values: []asn1.RawValue{{FullBytes: std03Marshal(t, sm9DataOID2026)}}}, {Type: sm9MessageDigestOID2026, Values: []asn1.RawValue{{FullBytes: std03Marshal(t, md[:])}}}}
	input, e := asn1.MarshalWithParams(attrs, "set")
	if e != nil {
		t.Fatal(e)
	}
	sig, e := sm9.SignASN1(rand.Reader, user, input)
	if e != nil {
		t.Fatal(e)
	}
	var signature sm9Signature2026
	if _, e = asn1.Unmarshal(sig, &signature); e != nil {
		t.Fatal(e)
	}
	sm9body := sm9SignedBody2026{Version: 2, Digests: []pkix.AlgorithmIdentifier{{Algorithm: sm9DigestOID2026}}, Content: sm9Encap2026{Type: sm9DataOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: std03Marshal(t, tst)}}, Signers: []sm9Signer2026{{Version: 2, Identifier: asn1.RawValue{FullBytes: id}, Digest: pkix.AlgorithmIdentifier{Algorithm: sm9DigestOID2026}, Attributes: attrs, Algorithm: pkix.AlgorithmIdentifier{Algorithm: sm9SignatureOID2026}, Signature: signature}}}
	sm9token, e := wrapContentInfo2026(sm9SignedOID2026, sm9body)
	if e != nil {
		t.Fatal(e)
	}
	pub, _ := master.PublicKey().MarshalASN1()
	requestDER := std03Marshal(t, struct {
		Version int
		Imprint struct {
			Algorithm pkix.AlgorithmIdentifier
			Digest    []byte
		}
		Policy  asn1.ObjectIdentifier
		Nonce   *big.Int
		CertReq bool
	}{2, struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}{pkix.AlgorithmIdentifier{Algorithm: sm9DigestOID2026}, h[:]}, asn1.ObjectIdentifier{1, 2, 3, 4, 5}, big.NewInt(777), true})
	return map[string]any{"notice": "PUBLIC TEST ONLY. Generated native mathematical token fixtures, not independent full-standard certification or a trusted TSA.", "message": encoded(message), "tstInfo": encoded(tst), "sm2Token": encoded(token), "sm9Token": encoded(sm9token), "sm9MasterPublic": encoded(pub), "request": encoded(requestDER), "certificate": encoded(der)}, key, cert, token
}

func TestGBTimestamp2025RealSignaturesAndNegative(t *testing.T) {
	f, key, cert, token := timestamp2025Fixture(t)
	for _, family := range []string{"SM2", "SM9"} {
		t.Run(family, func(t *testing.T) {
			field := "sm2Token"
			if family == "SM9" {
				field = "sm9Token"
			}
			req := request{Command: "timestampVerify2025", ParameterSet: family, Signature: f[field].(string), MasterPublic: f["sm9MasterPublic"].(string), LearningTrace: true}
			r, e := handle(req)
			if e != nil || r["verified"] != true || r["content"] != f["tstInfo"] || r["trustChecked"] != false {
				t.Fatalf("native v2 %v", e)
			}
			bad := req
			bad.Signature = std03ExtraOuter(t, req.Signature)
			if r, e := handle(bad); e == nil || r != nil {
				t.Fatal("extra ContentInfo returned a result")
			}
			der := std03Decode(t, req.Signature)
			der[len(der)-1] ^= 1
			bad = req
			bad.Signature = encoded(der)
			if r, e := handle(bad); e != nil || r["verified"] != false || r["content"] != nil {
				t.Fatal("bad timestamp mathematical signature not false/no-content", e)
			}
			bad = req
			bad.ParameterSet = map[string]string{"SM2": "SM9", "SM9": "SM2"}[family]
			if r, e := handle(bad); e == nil || r != nil {
				t.Fatal("cross-family token accepted")
			}
		})
	}
	inner, _ := openContentInfo2026(token, pkcs7.SM2OIDSignedData)
	var body sm2SignedBody2026
	asn1.Unmarshal(inner, &body)
	attrs, e := asn1.MarshalWithParams(body.Signers[0].Attributes, "set")
	if e != nil {
		t.Fatal(e)
	}
	t.Run("independent-OpenSSL-SM2-signature", func(t *testing.T) {
		dir := t.TempDir()
		pub, e := smx509.MarshalPKIXPublicKey(&key.PublicKey)
		if e != nil {
			t.Fatal(e)
		}
		os.WriteFile(filepath.Join(dir, "pub.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0600)
		os.WriteFile(filepath.Join(dir, "attrs.der"), attrs, 0600)
		os.WriteFile(filepath.Join(dir, "sig.der"), body.Signers[0].Signature, 0600)
		cmd := exec.Command(std03OpenSSL(t), "pkeyutl", "-verify", "-pubin", "-inkey", filepath.Join(dir, "pub.pem"), "-rawin", "-digest", "sm3", "-pkeyopt", "distid:1234567812345678", "-in", filepath.Join(dir, "attrs.der"), "-sigfile", filepath.Join(dir, "sig.der"))
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("OpenSSL independently rejects actual GB token signature: %v %s", e, out)
		}
	})
	_ = cert
	for _, legacy := range []bool{false, true} {
		clone := body
		clone.Digests = append([]pkix.AlgorithmIdentifier{}, body.Digests...)
		clone.Signers = append([]sm2Signer2026{}, body.Signers...)
		clone.Digests[0].Algorithm = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 401, 1}
		clone.Signers[0].Digest.Algorithm = clone.Digests[0].Algorithm
		if legacy {
			clone.Signers[0].Version = 1
			clone.Signers[0].Algorithm.Algorithm = pkcs7.OIDDigestAlgorithmSM2SM3
		}
		der, _ := wrapContentInfo2026(pkcs7.SM2OIDSignedData, clone)
		r, e := handle(request{Command: "timestampVerify2025", ParameterSet: "SM2", Signature: encoded(der)})
		if e != nil || r["content"] != f["tstInfo"] {
			t.Fatalf("registered unkeyed SM3 alias/legacy signer: %v", e)
		}
	}
	bad := body
	bad.Content.Type = sm9DataOID2026
	der, _ := wrapContentInfo2026(pkcs7.SM2OIDSignedData, bad)
	if r, e := handle(request{Command: "timestampVerify2025", ParameterSet: "SM2", Signature: encoded(der)}); e == nil || r != nil {
		t.Fatal("cross-family eContentType accepted")
	}
	// No mutation of the original mathematical signature or token bytes.
	if !bytes.Equal(std03Decode(t, f["sm2Token"].(string)), token) {
		t.Fatal("fixture modified")
	}
	if path := os.Getenv("GB_TIMESTAMP_FIXTURE_PATH"); path != "" {
		data, e := json.MarshalIndent(f, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
