package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/smx509"
)

type cmsPDFTestMaterial struct {
	certDER, keyDER []byte
	cert            *smx509.Certificate
	key             *rsa.PrivateKey
}

func cmsPDFTestIdentity(t *testing.T) cmsPDFTestMaterial {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	serial.Add(serial, big.NewInt(1))
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY PDF recipient"}, SubjectKeyId: []byte("PUBLIC_TEST_ONLY_SKI"), NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageKeyEncipherment}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	cert, err := smx509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	return cmsPDFTestMaterial{certDER, keyDER, cert, key}
}
func cmsPDFTestPayload() []byte {
	return append([]byte("0123456789abcdefghij"), 0xff, 0xff, 0xff, 0xfc)
}
func cmsPDFTestRequest(t *testing.T, m cmsPDFTestMaterial, cipher pkcs.Cipher, plain []byte) request {
	t.Helper()
	der, err := pkcs7.Encrypt(cipher, plain, []*smx509.Certificate{m.cert})
	if err != nil {
		t.Fatal(err)
	}
	return request{Command: "cmsEnvelopedDecrypt", Purpose: "pdf-pubsec", Certificate: encoded(m.certDER), PrivateKey: encoded(m.keyDER), Ciphertext: encoded(der)}
}
func cmsPDFTestOpen(t *testing.T, req request) (cmsPDFContentInfo, cmsPDFEnvelope) {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(req.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	var wrapper cmsPDFContentInfo
	if err = strictDER2026(der, &wrapper, "test ContentInfo"); err != nil {
		t.Fatal(err)
	}
	var envelope cmsPDFEnvelope
	if err = strictDER2026(wrapper.Content.Bytes, &envelope, "test EnvelopedData"); err != nil {
		t.Fatal(err)
	}
	return wrapper, envelope
}
func cmsPDFTestMarshal(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
func cmsPDFTestWrite(t *testing.T, req request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
	t.Helper()
	w.Content.FullBytes = nil
	w.Content.Bytes = cmsPDFTestMarshal(t, e)
	req.Ciphertext = encoded(cmsPDFTestMarshal(t, w))
	return req
}
func cmsPDFTestAppend(t *testing.T, der []byte, extra []byte) []byte {
	t.Helper()
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(der, &raw); err != nil {
		t.Fatal(err)
	}
	raw.FullBytes = nil
	raw.Bytes = append(append([]byte(nil), raw.Bytes...), extra...)
	return cmsPDFTestMarshal(t, raw)
}
func cmsPDFTestReject(t *testing.T, req request, notFound bool) {
	t.Helper()
	calls := 0
	req.observer = func(observer.Step) { calls++ }
	data, err := handleCMSEnvelopedPDF(req)
	if err == nil || data != nil || calls != 0 {
		t.Fatalf("failure leaked data/steps: data=%v err=%v steps=%d", data, err, calls)
	}
	if strings.HasPrefix(err.Error(), "CMS_RECIPIENT_NOT_FOUND:") != notFound {
		t.Fatalf("wrong missing-recipient contract: %v", err)
	}
}

func TestCMSEnvelopedPDFSupportedAlgorithmsAndCommand20261024(t *testing.T) {
	m := cmsPDFTestIdentity(t)
	payload := cmsPDFTestPayload()
	for _, c := range []pkcs.Cipher{pkcs.AES128CBC, pkcs.AES192CBC, pkcs.AES256CBC, pkcs.TripleDESCBC} {
		t.Run(c.OID().String(), func(t *testing.T) {
			req := cmsPDFTestRequest(t, m, c, payload)
			data, err := handle(req)
			if err != nil {
				t.Fatal(err)
			}
			if data["content"] != encoded(payload) || data["recipientCount"] != 1 || data["matchedRecipient"] != 0 || data["contentEncryptionAlgorithm"] != c.OID().String() || data["keyEncryptionAlgorithm"] != pkcs7.OIDEncryptionAlgorithmRSA.String() || data["trustChecked"] != false || data["integrityProtected"] != false {
				t.Fatalf("wrong result: %v", data)
			}
			if _, ok := data["learningSteps"]; ok {
				t.Fatal("unrequested trace")
			}
			req.LearningTrace = true
			data, err = handle(req)
			if err != nil {
				t.Fatal(err)
			}
			steps, ok := data["learningSteps"].([]observer.Step)
			if !ok || len(steps) != 1 || !bytes.Equal(sm2TraceValue(t, steps, "实际20字节seed"), payload[:20]) || !bytes.Equal(sm2TraceValue(t, steps, "实际4字节权限原始字节"), payload[20:]) {
				t.Fatal("missing actual single-execution seed/rights trace")
			}
		})
	}
	base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, payload)
	p8, err := x509.MarshalPKCS8PrivateKey(m.key)
	if err != nil {
		t.Fatal(err)
	}
	for _, keyBytes := range [][]byte{p8, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER})} {
		req := base
		req.PrivateKey = encoded(keyBytes)
		req.Certificate = encoded(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.certDER}))
		if data, err := handle(req); err != nil || data["content"] != encoded(payload) {
			t.Fatalf("DER/PEM: %v", err)
		}
	}
	bad := base
	bad.Command = "pkcs7Verify"
	cmsPDFTestReject(t, bad, false)
	bad = base
	bad.Purpose = ""
	cmsPDFTestReject(t, bad, false)
	bad = base
	bad.Purpose = "general-cms"
	cmsPDFTestReject(t, bad, false)
	// CBC is malleable: an IV change can alter the seed without breaking
	// padding. Successful opening must still make no integrity/trust claim.
	w, e := cmsPDFTestOpen(t, base)
	var iv []byte
	if _, err = asn1.Unmarshal(e.EncryptedContent.Algorithm.Parameters.FullBytes, &iv); err != nil {
		t.Fatal(err)
	}
	iv[0] ^= 1
	e.EncryptedContent.Algorithm.Parameters = asn1.RawValue{FullBytes: cmsPDFTestMarshal(t, iv)}
	altered, err := handle(cmsPDFTestWrite(t, base, w, e))
	expected := append([]byte(nil), payload...)
	expected[0] ^= 1
	if err != nil || altered["content"] != encoded(expected) || altered["integrityProtected"] != false || altered["trustChecked"] != false {
		t.Fatalf("CBC semantics: %v %v", altered, err)
	}
}

func TestCMSEnvelopedPDFStrictStructureAndFailureIsolation20261024(t *testing.T) {
	m := cmsPDFTestIdentity(t)
	base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, cmsPDFTestPayload())
	cases := map[string]func(request, cmsPDFContentInfo, cmsPDFEnvelope) request{
		"outer-type": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			w.Type = pkcs7.OIDSignedData
			return cmsPDFTestWrite(t, r, w, e)
		},
		"outer-not-explicit": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			w.Content.IsCompound = false
			return cmsPDFTestWrite(t, r, w, e)
		},
		"version": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Version = 2
			return cmsPDFTestWrite(t, r, w, e)
		},
		"zero-recipients": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients = nil
			return cmsPDFTestWrite(t, r, w, e)
		},
		"too-many-recipients": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			for len(e.Recipients) < 65 {
				e.Recipients = append(e.Recipients, e.Recipients[0])
			}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"recipient-version": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].Version = 2
			return cmsPDFTestWrite(t, r, w, e)
		},
		"ski": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].Identifier.Issuer = asn1.RawValue{Class: 2, Tag: 0, Bytes: []byte{1, 2}}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"negative-serial": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].Identifier.Serial = big.NewInt(-1)
			return cmsPDFTestWrite(t, r, w, e)
		},
		"rsa-oaep-must-not-decrypt-v15": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].KeyEncryptionAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"rsa-unknown": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].KeyEncryptionAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3, 4}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"rsa-absent-null": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].KeyEncryptionAlgorithm.Parameters = asn1.RawValue{}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"rsa-wrong-param": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].KeyEncryptionAlgorithm.Parameters = asn1.RawValue{FullBytes: []byte{4, 0}}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"rsa-short-encrypted-key": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].EncryptedKey = e.Recipients[0].EncryptedKey[:128]
			return cmsPDFTestWrite(t, r, w, e)
		},
		"rsa-bad-encrypted-key": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients[0].EncryptedKey = bytes.Repeat([]byte{0xff}, m.key.Size())
			return cmsPDFTestWrite(t, r, w, e)
		},
		"data-type": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Type = pkcs7.OIDSignedData
			return cmsPDFTestWrite(t, r, w, e)
		},
		"content-unknown": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"content-gcm": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Algorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"iv-absent": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Algorithm.Parameters = asn1.RawValue{}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"iv-null": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Algorithm.Parameters = asn1.NullRawValue
			return cmsPDFTestWrite(t, r, w, e)
		},
		"iv-short": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Algorithm.Parameters = asn1.RawValue{FullBytes: cmsPDFTestMarshal(t, make([]byte, 8))}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"constructed-cipher-wrong-chunk-tag": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Content.FullBytes = nil
			e.EncryptedContent.Content.IsCompound = true
			e.EncryptedContent.Content.Bytes = cmsPDFTestMarshal(t, asn1.BitString{Bytes: e.EncryptedContent.Content.Bytes, BitLength: len(e.EncryptedContent.Content.Bytes) * 8})
			return cmsPDFTestWrite(t, r, w, e)
		},
		"cipher-31": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Content.FullBytes = nil
			e.EncryptedContent.Content.Bytes = e.EncryptedContent.Content.Bytes[:31]
			return cmsPDFTestWrite(t, r, w, e)
		},
		"cipher-absent": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.EncryptedContent.Content = asn1.RawValue{Class: 2, Tag: 0}
			return cmsPDFTestWrite(t, r, w, e)
		},
		"duplicate-match": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			e.Recipients = append(e.Recipients, e.Recipients[0])
			return cmsPDFTestWrite(t, r, w, e)
		},
		"unprotected-unknown-field": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			w.Content.FullBytes = nil
			w.Content.Bytes = cmsPDFTestAppend(t, cmsPDFTestMarshal(t, e), []byte{0xa1, 0})
			r.Ciphertext = encoded(cmsPDFTestMarshal(t, w))
			return r
		},
		"nested-trailing-field": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			w.Content.FullBytes = nil
			w.Content.Bytes = append(cmsPDFTestMarshal(t, e), 5, 0)
			r.Ciphertext = encoded(cmsPDFTestMarshal(t, w))
			return r
		},
		"eci-extra-field": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			badECI := cmsPDFTestAppend(t, cmsPDFTestMarshal(t, e.EncryptedContent), []byte{5, 0})
			body := struct {
				Version    int
				Recipients []cmsPDFRecipient `asn1:"set"`
				Content    asn1.RawValue
			}{e.Version, e.Recipients, asn1.RawValue{FullBytes: badECI}}
			w.Content.FullBytes = nil
			w.Content.Bytes = cmsPDFTestMarshal(t, body)
			r.Ciphertext = encoded(cmsPDFTestMarshal(t, w))
			return r
		},
		"originator-info": func(r request, w cmsPDFContentInfo, e cmsPDFEnvelope) request {
			body := struct {
				Version    int
				Originator asn1.RawValue
				Recipients []cmsPDFRecipient `asn1:"set"`
				Content    cmsPDFEncryptedContent
			}{0, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true}, e.Recipients, e.EncryptedContent}
			w.Content.FullBytes = nil
			w.Content.Bytes = cmsPDFTestMarshal(t, body)
			r.Ciphertext = encoded(cmsPDFTestMarshal(t, w))
			return r
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) { w, e := cmsPDFTestOpen(t, base); cmsPDFTestReject(t, mutate(base, w, e), false) })
	}
	der, _ := base64.StdEncoding.DecodeString(base.Ciphertext)
	for name, raw := range map[string][]byte{"truncated": der[:len(der)-1], "tail": append(append([]byte(nil), der...), 5, 0), "outer-extra": cmsPDFTestAppend(t, der, []byte{5, 0}), "over-limit": make([]byte, cmsPDFMaterialLimit+1), "empty": nil} {
		t.Run(name, func(t *testing.T) { r := base; r.Ciphertext = encoded(raw); cmsPDFTestReject(t, r, false) })
	}
	for _, n := range []int{0, 16, 23, 25, 31, 32} {
		r := cmsPDFTestRequest(t, m, pkcs.AES128CBC, bytes.Repeat([]byte{0x42}, n))
		cmsPDFTestReject(t, r, false)
	}
	// Error envelopes never expose candidate learning steps either.
	bad := base
	bad.LearningTrace = true
	bad.Ciphertext = encoded(der[:len(der)-1])
	data, err := handle(bad)
	if err == nil || data != nil {
		t.Fatal("command failure exposed data")
	}
}

func TestCMSEnvelopedPDFRecipientSelectionAndMaterialBounds20261024(t *testing.T) {
	m := cmsPDFTestIdentity(t)
	base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, cmsPDFTestPayload())
	w, e := cmsPDFTestOpen(t, base)
	other := e.Recipients[0]
	other.Identifier.Serial = big.NewInt(9999)
	e.Recipients = append(e.Recipients, other)
	for len(e.Recipients) < 64 {
		r := other
		r.Identifier.Serial = big.NewInt(int64(10000 + len(e.Recipients)))
		e.Recipients = append(e.Recipients, r)
	}
	multi := cmsPDFTestWrite(t, base, w, e)
	_, canonical := cmsPDFTestOpen(t, multi)
	expected := -1
	for i, r := range canonical.Recipients {
		if r.Identifier.Serial.Cmp(m.cert.SerialNumber) == 0 {
			expected = i
		}
	}
	result, err := handle(multi)
	if err != nil || result["recipientCount"] != 64 || result["matchedRecipient"] != expected || result["content"] != encoded(cmsPDFTestPayload()) {
		t.Fatalf("64-recipient selection: %v %v", result, err)
	}
	w, e = cmsPDFTestOpen(t, base)
	e.Recipients[0].Identifier.Serial = big.NewInt(12345)
	cmsPDFTestReject(t, cmsPDFTestWrite(t, base, w, e), true)
	w, e = cmsPDFTestOpen(t, base)
	e.Recipients[0].Identifier.Issuer = asn1.RawValue{FullBytes: cmsPDFTestMarshal(t, pkix.Name{CommonName: "Different issuer"}.ToRDNSequence())}
	cmsPDFTestReject(t, cmsPDFTestWrite(t, base, w, e), true)
	// Any unrelated unsupported recipient still makes this scoped CMS unsupported;
	// it must not become a skippable "not found" result.
	w, e = cmsPDFTestOpen(t, base)
	e.Recipients[0].Identifier.Serial = big.NewInt(12345)
	e.Recipients[0].KeyEncryptionAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	cmsPDFTestReject(t, cmsPDFTestWrite(t, base, w, e), false)
	wrong := cmsPDFTestIdentity(t)
	bad := base
	bad.PrivateKey = encoded(wrong.keyDER)
	cmsPDFTestReject(t, bad, false)
	bad = base
	bad.Certificate = encoded(wrong.certDER)
	bad.PrivateKey = encoded(wrong.keyDER)
	cmsPDFTestReject(t, bad, true)
	for name, keyBytes := range map[string][]byte{
		"multiple-pem":             append(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER})...),
		"encrypted-pem":            pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: m.keyDER}),
		"legacy-encrypted-headers": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}}),
		"key-tail":                 append(append([]byte(nil), m.keyDER...), 5, 0), "key-over-limit": make([]byte, cmsPDFMaterialLimit+1),
	} {
		t.Run(name, func(t *testing.T) { r := base; r.PrivateKey = encoded(keyBytes); cmsPDFTestReject(t, r, false) })
	}
	var p1 cmsPDFPKCS1
	if err := strictDER2026(m.keyDER, &p1, "RSA test key"); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*cmsPDFPKCS1){"even-e": func(k *cmsPDFPKCS1) { k.E = 2 }, "large-e": func(k *cmsPDFPKCS1) { k.E = 2147483648 }, "large-n": func(k *cmsPDFPKCS1) { k.N = new(big.Int).Lsh(big.NewInt(1), 8192) }, "small-n": func(k *cmsPDFPKCS1) { k.N = big.NewInt(17) }, "large-private-integer": func(k *cmsPDFPKCS1) { k.D = new(big.Int).Lsh(big.NewInt(1), 8192) }, "invalid-rsa": func(k *cmsPDFPKCS1) { k.Q = big.NewInt(3) }} {
		t.Run(name, func(t *testing.T) {
			key := p1
			mutate(&key)
			r := base
			r.PrivateKey = encoded(cmsPDFTestMarshal(t, key))
			cmsPDFTestReject(t, r, false)
		})
	}
	bad = base
	bad.Certificate = encoded(append(append([]byte(nil), m.certDER...), 5, 0))
	cmsPDFTestReject(t, bad, false)
	// A real non-RSA certificate must not be treated as RSA by its signature OID.
	ec := std03SM2(t, 20261025)
	bad = base
	bad.Certificate = encoded(ec.cert.Raw)
	cmsPDFTestReject(t, bad, false)
}

func TestCMSEnvelopedPDFIndependentOpenSSL20261024(t *testing.T) {
	tool := std03OpenSSL(t)
	m := cmsPDFTestIdentity(t)
	payload := cmsPDFTestPayload()
	dir := t.TempDir()
	certPath, keyPath, inputPath := filepath.Join(dir, "recipient.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "payload.bin")
	for path, data := range map[string][]byte{certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.certDER}), keyPath: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER}), inputPath: payload} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command(tool, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("OpenSSL %v: %v %s", args, err, out)
		}
		return out
	}
	fixtures := make(map[string]any)
	for _, pair := range []struct {
		name, flag string
		cipher     pkcs.Cipher
	}{{"AES128CBC", "-aes-128-cbc", pkcs.AES128CBC}, {"AES192CBC", "-aes-192-cbc", pkcs.AES192CBC}, {"AES256CBC", "-aes-256-cbc", pkcs.AES256CBC}, {"TripleDESCBC", "-des3", pkcs.TripleDESCBC}} {
		t.Run(pair.name, func(t *testing.T) {
			fromSSL := run("cms", "-encrypt", "-binary", "-in", inputPath, "-outform", "DER", pair.flag, certPath)
			req := request{Command: "cmsEnvelopedDecrypt", Purpose: "pdf-pubsec", Certificate: encoded(m.certDER), PrivateKey: encoded(m.keyDER), Ciphertext: encoded(fromSSL), LearningTrace: true}
			result, err := handle(req)
			if err != nil || result["content"] != encoded(payload) {
				t.Fatalf("OpenSSL→native: %v %v", result, err)
			}
			vendor := cmsPDFTestRequest(t, m, pair.cipher, payload)
			vendorDER, _ := base64.StdEncoding.DecodeString(vendor.Ciphertext)
			vendorPath := filepath.Join(dir, pair.name+"-vendor.der")
			if err = os.WriteFile(vendorPath, vendorDER, 0600); err != nil {
				t.Fatal(err)
			}
			if got := run("cms", "-decrypt", "-binary", "-inform", "DER", "-in", vendorPath, "-recip", certPath, "-inkey", keyPath); !bytes.Equal(got, payload) {
				t.Fatal("native→OpenSSL payload mismatch")
			}
			fixtures[pair.name] = map[string]any{"ciphertext": encoded(fromSSL), "expectedPayload": encoded(payload), "algorithm": pair.cipher.OID().String()}
		})
	}
	oaep := run("cms", "-encrypt", "-binary", "-in", inputPath, "-outform", "DER", "-aes-128-cbc", "-recip", certPath, "-keyopt", "rsa_padding_mode:oaep")
	oaepResult, err := handle(request{Command: "cmsEnvelopedDecrypt", Purpose: "pdf-pubsec", Certificate: encoded(m.certDER), PrivateKey: encoded(m.keyDER), Ciphertext: encoded(oaep)})
	if err != nil || oaepResult["content"] != encoded(payload) {
		t.Fatalf("OpenSSL OAEP default → native: %v %v", oaepResult, err)
	}
	if dest := os.Getenv("CMS_PDF_FIXTURE_PATH"); dest != "" {
		fixture := map[string]any{"scope": "PUBLIC TEST ONLY. Ephemeral RSA private key; never bundle into resources/installers.", "createdUTC": time.Now().UTC().Format(time.RFC3339), "opensslVersion": strings.TrimSpace(string(run("version"))), "certificate": encoded(m.certDER), "privateKey": encoded(m.keyDER), "payload": encoded(payload), "cases": fixtures, "oaepSupported": encoded(oaep)}
		b, err := json.MarshalIndent(fixture, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(dest, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCMSEnvelopedPDFOAEPAndSKIOpenSSL20261024(t *testing.T) {
	tool := std03OpenSSL(t)
	m := cmsPDFTestIdentity(t)
	dir := t.TempDir()
	certPath, keyPath, inputPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "input.bin")
	for path, data := range map[string][]byte{certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.certDER}), keyPath: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER}), inputPath: cmsPDFTestPayload()} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, ski := range []bool{false, true} {
		for _, hash := range []string{"sha1", "sha224", "sha256", "sha384", "sha512"} {
			t.Run(fmt.Sprintf("ski=%v/%s", ski, hash), func(t *testing.T) {
				args := []string{"cms", "-encrypt", "-binary", "-in", inputPath, "-outform", "DER", "-aes-256-cbc"}
				if ski {
					args = append(args, "-keyid")
				}
				args = append(args, "-recip", certPath, "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:"+hash, "-keyopt", "rsa_mgf1_md:sha256", "-keyopt", "rsa_oaep_label:504446")
				der, err := exec.Command(tool, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("OpenSSL %v: %v %s", args, err, der)
				}
				req := request{Command: "cmsEnvelopedDecrypt", Purpose: "pdf-pubsec", Certificate: encoded(m.certDER), PrivateKey: encoded(m.keyDER), Ciphertext: encoded(der), LearningTrace: true}
				result, err := handle(req)
				if err != nil || result["content"] != encoded(cmsPDFTestPayload()) || result["keyEncryptionAlgorithm"] != "1.2.840.113549.1.1.7" {
					t.Fatalf("actual OpenSSL OAEP: %v %v", result, err)
				}
				if ski && result["recipientIdentifier"] != "subjectKeyIdentifier" {
					t.Fatal("SKI was not preserved")
				}
				var wrapper cmsPDFContentInfo
				var envelope cmsPDFEnvelopeRaw
				if err = strictDER2026(der, &wrapper, "test outer"); err != nil {
					t.Fatal(err)
				}
				if err = strictDER2026(wrapper.Content.Bytes, &envelope, "test body"); err != nil {
					t.Fatal(err)
				}
				// Correct OAEP ciphertext must fail with a different declared label;
				// no seed/rights or successful learning steps may escape.
				envelope.Recipients[0].KeyEncryptionAlgorithm.Parameters = asn1.RawValue{FullBytes: []byte{0x30, 0}}
				wrapper.Content.FullBytes = nil
				wrapper.Content.Bytes = cmsPDFTestMarshal(t, envelope)
				bad := req
				bad.Ciphertext = encoded(cmsPDFTestMarshal(t, wrapper))
				cmsPDFTestReject(t, bad, false)
				if ski {
					envelope.Recipients[0].Identifier.Bytes = bytes.Repeat([]byte{0x45}, len(m.cert.SubjectKeyId))
					envelope.Recipients[0].Identifier.FullBytes = nil
					wrapper.Content.Bytes = cmsPDFTestMarshal(t, envelope)
					bad.Ciphertext = encoded(cmsPDFTestMarshal(t, wrapper))
					cmsPDFTestReject(t, bad, true)
				}
			})
		}
	}
}

func TestCMSEnvelopedPDFInvalidUTF8UnrelatedRecipient20261024(t *testing.T) {
	m := cmsPDFTestIdentity(t)
	base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, cmsPDFTestPayload())
	w, e := cmsPDFTestOpen(t, base)
	unrelated := e.Recipients[0]
	unrelated.Identifier.Serial = big.NewInt(123456789)
	// The control recipient is a complete valid DER Name with a UTF8String CN.
	unrelated.Identifier.Issuer = asn1.RawValue{FullBytes: []byte{0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x52}}
	e.Recipients = append(e.Recipients, unrelated)
	control, err := handle(cmsPDFTestWrite(t, base, w, e))
	if err != nil || control["content"] != encoded(cmsPDFTestPayload()) {
		t.Fatalf("valid unrelated-recipient control: %v %v", control, err)
	}
	// Same correct structure/length, but FF is not a valid UTF-8 code unit. The
	// bad recipient is not selected; this must still be a hard structural error.
	e.Recipients[1].Identifier.Issuer = asn1.RawValue{FullBytes: []byte{0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0xff}}
	cmsPDFTestReject(t, cmsPDFTestWrite(t, base, w, e), false)
}
