package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/smx509"
)

func p7DetailedCall(t *testing.T, der []byte, detached bool, input []byte, inspect bool) map[string]any {
	t.Helper()
	req := request{Command: "pkcs7Verify", Signature: encoded(der), Detached: detached}
	if input != nil {
		req.Input, req.inputPresent = encoded(input), true
	}
	if inspect {
		req.ParameterSet = "inspect"
	}
	result, err := handle(req)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestP7DetailedCompatibility20261026(t *testing.T) {
	certDER, keyDER := testRSACertificate(t)
	cert, err := smx509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := parsePrivateKey(keyDER)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("TEST ONLY P7 original\x00\r\n")
	fixture := func(detached, noAttrs bool, signerCount int) []byte {
		sd, err := pkcs7.NewSignedData(content)
		if err != nil {
			t.Fatal(err)
		}
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		for i := 0; i < signerCount; i++ {
			if noAttrs {
				err = sd.SignWithoutAttr(cert, key, pkcs7.SignerInfoConfig{})
			} else {
				err = sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{})
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if detached {
			sd.Detach()
		}
		der, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	t.Run("attached-exact-raw-input", func(t *testing.T) {
		der := fixture(false, false, 1)
		r := p7DetailedCall(t, der, false, nil, false)
		rows := r["signerDetails"].([]map[string]any)
		if r["verified"] != true || r["content"] != encoded(content) || len(rows) != 1 || rows[0]["certificateIndex"] != 1 {
			t.Fatalf("invalid result %+v", r)
		}
		a, _ := pkcs7.InspectSignedDataEncoding(der)
		raw := append([]byte(nil), a.SignerAttributes[0]...)
		raw[0] = 49
		if rows[0]["actualSignatureInput"] != encoded(raw) {
			t.Fatal("signedAttrs changed")
		}
		if rows[0]["chain"].(map[string]any)["status"] != "not-checked" || rows[0]["trust"].(map[string]any)["status"] != "not-checked" {
			t.Fatal("invented trust")
		}
	})
	t.Run("detached-missing-keeps-structure", func(t *testing.T) {
		der := fixture(true, false, 1)
		r := p7DetailedCall(t, der, false, nil, true)
		row := r["signerDetails"].([]map[string]any)[0]
		if r["verified"] != false || r["contentPresent"] != false || row["digest"].(map[string]any)["status"] != "missing-material" || row["mathematicalSignature"].(map[string]any)["status"] != "valid" {
			t.Fatalf("wrong separated result %+v", r)
		}
		if r, e := handle(request{Command: "pkcs7Verify", Signature: encoded(der)}); e == nil || r != nil {
			t.Fatal("ordinary absent-content contract relaxed")
		}
	})
	t.Run("detached-correct-and-tampered", func(t *testing.T) {
		der := fixture(true, false, 1)
		if r := p7DetailedCall(t, der, true, content, false); r["verified"] != true {
			t.Fatalf("valid detached rejected %+v", r)
		}
		r := p7DetailedCall(t, der, true, []byte("tampered"), false)
		row := r["signerDetails"].([]map[string]any)[0]
		if r["verified"] != false || row["digest"].(map[string]any)["status"] != "invalid" || row["mathematicalSignature"].(map[string]any)["status"] != "valid" {
			t.Fatalf("digest mismatch concealed signature %+v", r)
		}
	})
	t.Run("noattrs-content-not-duplicated", func(t *testing.T) {
		der := fixture(false, true, 1)
		r := p7DetailedCall(t, der, false, nil, true)
		row := r["signerDetails"].([]map[string]any)[0]
		if r["verified"] != true || row["actualSignatureInput"] != "" || row["signatureInputSource"] != "content" || row["actualSignatureInputLength"] != len(content) {
			t.Fatalf("wrong content reference %+v", r)
		}
	})
	t.Run("certificate-only-never-verified", func(t *testing.T) {
		der, err := pkcs7.DegenerateCertificate(certDER)
		if err != nil {
			t.Fatal(err)
		}
		r := p7DetailedCall(t, der, false, nil, false)
		if r["parsed"] != true || r["verified"] != false || r["containerKind"] != "certificateBundle" || r["certificateCount"] != 1 || r["signers"] != 0 {
			t.Fatalf("certificate-only %+v", r)
		}
	})
	t.Run("multisigner-and-one-tampered", func(t *testing.T) {
		// Distinct signer identifiers, each certificate retained exactly once.
		cert2DER, key2DER := testRSACertificate(t)
		cert2, _ := smx509.ParseCertificate(cert2DER)
		key2, _ := parsePrivateKey(key2DER)
		cert2.SerialNumber = big.NewInt(2)
		cert2.Subject.CommonName = "TEST ONLY second P7 signer"
		cert2DER, err = smx509.CreateCertificate(rand.Reader, cert2, cert2, key2.(crypto.Signer).Public(), key2)
		if err != nil {
			t.Fatal(err)
		}
		cert2, err = smx509.ParseCertificate(cert2DER)
		if err != nil {
			t.Fatal(err)
		}
		sd, _ := pkcs7.NewSignedData(content)
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		if err := sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
		if err := sd.AddSigner(cert2, key2, pkcs7.SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
		der, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		r := p7DetailedCall(t, der, false, nil, true)
		if r["verified"] != true || r["signers"] != 2 {
			t.Fatalf("multisigner %+v", r)
		}
		parsed, _ := pkcs7.Parse(der)
		sig := parsed.Signers[1].EncryptedDigest
		offset := bytes.Index(der, sig)
		if offset < 0 {
			t.Fatal("signature not located")
		}
		der[offset] ^= 1
		r = p7DetailedCall(t, der, false, nil, true)
		rows := r["signerDetails"].([]map[string]any)
		valid := 0
		for _, row := range rows {
			if row["mathematicalSignature"].(map[string]any)["status"] == "valid" {
				valid++
			}
		}
		if r["verified"] != false || valid != 1 {
			t.Fatalf("first failure swallowed remaining signer %+v", r)
		}
	})
	t.Run("trailing-and-truncated-rejected", func(t *testing.T) {
		der := fixture(false, false, 1)
		for _, bad := range [][]byte{append(append([]byte(nil), der...), 0), der[:len(der)-1], {0x30, 0x80, 0, 0}} {
			if r, e := handle(request{Command: "pkcs7Verify", ParameterSet: "inspect", Signature: encoded(bad)}); e == nil || r != nil {
				t.Fatal("bad ASN.1 accepted")
			}
		}
	})
	t.Run("inner-protected-attribute-order-not-repaired", func(t *testing.T) {
		der := fixture(false, false, 1)
		encoding, e := pkcs7.InspectSignedDataEncoding(der)
		if e != nil {
			t.Fatal(e)
		}
		raw := encoding.SignerAttributes[0]
		parts := pqcParamFields(t, raw)
		if len(parts) < 2 {
			t.Fatal("fixture has too few signedAttrs")
		}
		parts[0], parts[1] = parts[1], parts[0]
		var body []byte
		for _, part := range parts {
			body = append(body, part.FullBytes...)
		}
		changed, e := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: body})
		if e != nil {
			t.Fatal(e)
		}
		if len(changed) != len(raw) {
			t.Fatal("fixture attribute wrapper length changed")
		}
		mutated := bytes.Replace(der, raw, changed, 1)
		r := p7DetailedCall(t, mutated, false, nil, true)
		row := r["signerDetails"].([]map[string]any)[0]
		if r["verified"] != false || row["attributesEncoding"].(map[string]any)["status"] != "invalid" || row["mathematicalSignature"].(map[string]any)["status"] != "not-checked" {
			t.Fatal("inner attribute order silently repaired")
		}
	})
	t.Run("attached-input-conflict-never-replaces-content", func(t *testing.T) {
		der := fixture(false, false, 1)
		r := p7DetailedCall(t, der, true, []byte("wrong"), true)
		if r["verified"] != false || r["content"] != encoded(content) || r["contentSelection"].(map[string]any)["status"] != "invalid" {
			t.Fatal("conflicting input accepted")
		}
	})
}

func TestP7DetailedOpenSSLInterop20261026(t *testing.T) {
	exe := os.Getenv("OCT_P7_OPENSSL")
	if exe == "" {
		t.Skip("set OCT_P7_OPENSSL to run independent OpenSSL CMS positive/negative fixtures")
	}
	dir := t.TempDir()
	run := func(t *testing.T, args ...string) []byte {
		t.Helper()
		c := exec.Command(exe, args...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("OpenSSL %v: %v: %s", args, err, out)
		}
		return out
	}
	read := func(name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	content := append([]byte("TEST ONLY independent OpenSSL signed content\x00\r\n"), bytes.Repeat([]byte{1, 2, 3, 4}, 8192)...)
	if err := os.WriteFile(filepath.Join(dir, "message.bin"), content, 0600); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"RSA", "SM2"} {
		t.Run(family, func(t *testing.T) {
			cert, key := family+"-cert.pem", family+"-key.pem"
			args := []string{"req", "-x509", "-newkey", "rsa:2048", "-noenc", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=TEST ONLY P7 " + family, "-addext", "basicConstraints=critical,CA:FALSE"}
			if family == "SM2" {
				// A provider SM2 key is required. OpenSSL 3.5's generic EC key on
				// the SM2 curve does not support the SM2 distid control.
				run(t, "genpkey", "-algorithm", "SM2", "-out", key)
				args = []string{"req", "-new", "-x509", "-key", key, "-out", cert, "-days", "2", "-subj", "/CN=TEST ONLY P7 SM2", "-sm3", "-addext", "basicConstraints=critical,CA:FALSE"}
			}
			run(t, args...)
			for _, mode := range []string{"attached", "detached", "ber-stream", "noattrs"} {
				if family == "SM2" && (mode == "ber-stream" || mode == "noattrs") {
					continue
				} // independently assembled below; CLI cannot set SM2 ID in these modes.
				t.Run(mode, func(t *testing.T) {
					out := family + "-" + mode + ".der"
					args := []string{"cms", "-sign", "-binary", "-in", "message.bin", "-signer", cert, "-inkey", key, "-outform", "DER", "-out", out}
					if family == "SM2" {
						args = append(args, "-md", "sm3", "-keyopt", "distid:1234567812345678")
					} else {
						args = append(args, "-md", "sha256")
					}
					if mode != "detached" {
						args = append(args, "-nodetach")
					}
					if mode == "ber-stream" {
						args = append(args, "-stream")
					}
					if mode == "noattrs" {
						args = append(args, "-noattr")
					}
					run(t, args...)
					verify := []string{"cms", "-verify", "-binary", "-inform", "DER", "-in", out, "-noverify", "-out", "verified.bin"}
					if mode == "detached" {
						verify = append(verify, "-content", "message.bin")
					}
					if family == "RSA" {
						run(t, verify...)
						if !bytes.Equal(read("verified.bin"), content) {
							t.Fatal("OpenSSL content changed")
						}
					}
					var external []byte
					if mode == "detached" {
						external = content
					}
					r := p7DetailedCall(t, read(out), mode == "detached", external, true)
					if r["verified"] != true || r["content"] != encoded(content) {
						t.Fatalf("independent %s/%s rejected %+v", family, mode, r)
					}
					if family == "SM2" {
						row := r["signerDetails"].([]map[string]any)[0]
						for name, value := range map[string]string{"actual-tbs.bin": row["actualSignatureInput"].(string), "actual-sig.bin": row["signature"].(string)} {
							if e := os.WriteFile(filepath.Join(dir, name), requireDecoded(t, value, name), 0600); e != nil {
								t.Fatal(e)
							}
						}
						run(t, "x509", "-in", cert, "-pubkey", "-noout", "-out", "SM2-pub.pem")
						run(t, "pkeyutl", "-verify", "-rawin", "-digest", "sm3", "-pubin", "-inkey", "SM2-pub.pem", "-pkeyopt", "distid:1234567812345678", "-in", "actual-tbs.bin", "-sigfile", "actual-sig.bin")
					}
				})
			}
		})
	}
	t.Run("SM2-independent-raw-noattrs-and-BER-envelope", func(t *testing.T) {
		run(t, "pkeyutl", "-sign", "-rawin", "-digest", "sm3", "-inkey", "SM2-key.pem", "-pkeyopt", "distid:1234567812345678", "-in", "message.bin", "-out", "SM2-raw.sig")
		run(t, "pkeyutl", "-verify", "-rawin", "-digest", "sm3", "-pubin", "-inkey", "SM2-pub.pem", "-pkeyopt", "distid:1234567812345678", "-in", "message.bin", "-sigfile", "SM2-raw.sig")
		certBlock, _ := pem.Decode(read("SM2-cert.pem"))
		if certBlock == nil {
			t.Fatal("SM2 PEM certificate missing")
		}
		cert, e := smx509.ParseCertificate(certBlock.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		type identity struct {
			Issuer asn1.RawValue
			Serial *big.Int
		}
		type signer struct {
			Version            int
			Identity           identity
			Digest             pkix.AlgorithmIdentifier
			SignatureAlgorithm pkix.AlgorithmIdentifier
			Signature          []byte
		}
		type ci struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
		}
		type sd struct {
			Version      int
			Digests      []pkix.AlgorithmIdentifier `asn1:"set"`
			Content      ci
			Certificates asn1.RawValue `asn1:"optional,tag:0"`
			Signers      []signer      `asn1:"set"`
		}
		digest := pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSM3}
		octets, _ := asn1.Marshal(content)
		body := sd{1, []pkix.AlgorithmIdentifier{digest}, ci{pkcs7.OIDData, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: octets}}, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: cert.Raw}, []signer{{1, identity{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber}, digest, pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSM2SM3}, read("SM2-raw.sig")}}}
		der, e := wrapContentInfo2026(pkcs7.OIDSignedData, body)
		if e != nil {
			t.Fatal(e)
		}
		var root asn1.RawValue
		if _, e = asn1.Unmarshal(der, &root); e != nil {
			t.Fatal(e)
		}
		ber := append([]byte{0x30, 0x80}, root.Bytes...)
		ber = append(ber, 0, 0)
		for _, encoded := range [][]byte{der, ber} {
			r := p7DetailedCall(t, encoded, false, nil, true)
			if r["verified"] != true {
				t.Fatal("independent SM2 raw signature container rejected")
			}
		}
	})
	// Independent multi-signer RSA container and certificate-only PKCS#7.
	run(t, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-keyout", "RSA2-key.pem", "-out", "RSA2-cert.pem", "-days", "2", "-subj", "/CN=TEST ONLY P7 RSA2")
	run(t, "cms", "-sign", "-binary", "-nodetach", "-in", "message.bin", "-signer", "RSA-cert.pem", "-inkey", "RSA-key.pem", "-signer", "RSA2-cert.pem", "-inkey", "RSA2-key.pem", "-outform", "DER", "-out", "multi.der", "-md", "sha256")
	run(t, "cms", "-verify", "-binary", "-inform", "DER", "-in", "multi.der", "-noverify", "-out", "verified.bin")
	if r := p7DetailedCall(t, read("multi.der"), false, nil, true); r["verified"] != true || r["signers"] != 2 {
		t.Fatal("independent multisigner failed")
	}
	run(t, "crl2pkcs7", "-nocrl", "-certfile", "RSA-cert.pem", "-outform", "DER", "-out", "certificates.p7b")
	if r := p7DetailedCall(t, read("certificates.p7b"), false, nil, true); r["containerKind"] != "certificateBundle" || r["verified"] != false {
		t.Fatal("independent cert-only failed")
	}
}

func TestP7UserMaterials20261026(t *testing.T) {
	materials := os.Getenv("OCT_P7_USER_MATERIALS")
	if materials == "" {
		t.Skip("set OCT_P7_USER_MATERIALS to validate user-authorized copied samples")
	}
	read := func(path string) []byte {
		t.Helper()
		v, e := os.ReadFile(filepath.Join(materials, path))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	t.Run("provided-p7b", func(t *testing.T) {
		r := p7DetailedCall(t, read("certificates/root-RSA2048.p7b"), false, nil, true)
		if r["containerKind"] != "certificateBundle" || r["verified"] != false || r["certificateCount"] != 1 {
			t.Fatalf("provided P7B failed %+v", r)
		}
		t.Log("actual P7B parsed, one certificate, zero signers, not signature-verified")
	})
	t.Run("har-actual-sm2-signed-data", func(t *testing.T) {
		r := p7DetailedCall(t, read("har-candidates/sample-002.der"), false, nil, true)
		if output := os.Getenv("OCT_P7_REPORT_OUTPUT"); output != "" {
			b, e := json.MarshalIndent(r, "", "  ")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(output, b, 0600); e != nil {
				t.Fatal(e)
			}
		}
		rows := r["signerDetails"].([]map[string]any)
		summary := map[string]any{"parsed": r["parsed"], "verified": r["verified"], "contentSource": r["contentSource"], "contentLength": r["contentLength"], "signers": r["signers"], "certificateCount": r["certificateCount"]}
		for _, row := range rows {
			summary["signatureAlgorithm"] = row["signatureAlgorithm"]
			summary["digest"] = row["digest"].(map[string]any)["status"]
			summary["math"] = row["mathematicalSignature"]
			summary["attributes"] = row["attributes"]
		}
		b, _ := json.Marshal(summary)
		t.Log(string(b))
		if r["parsed"] != true || len(rows) != 1 {
			t.Fatal("real HAR signature did not parse")
		}
	})
}
