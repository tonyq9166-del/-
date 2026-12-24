package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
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
)

func TestCMSEnvelopedPDFAESUnwrapRFC3394(t *testing.T) {
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, v := range []struct{ k, c, p string }{
		{"000102030405060708090A0B0C0D0E0F", "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5", "00112233445566778899AABBCCDDEEFF"},
		{"000102030405060708090A0B0C0D0E0F1011121314151617", "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D", "00112233445566778899AABBCCDDEEFF"},
		{"000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7", "00112233445566778899AABBCCDDEEFF"},
	} {
		p, err := cmsPDFAESUnwrap(decode(v.k), decode(v.c))
		if err != nil || !bytes.Equal(p, decode(v.p)) {
			t.Fatalf("RFC3394: %x %v", p, err)
		}
		c := decode(v.c)
		c[len(c)-1] ^= 1
		if p, err = cmsPDFAESUnwrap(decode(v.k), c); err == nil || p != nil {
			t.Fatal("unwrap integrity leaked candidate")
		}
	}
}

// Convert only test envelope shells to BER indefinite encodings. OCTET payload
// chunks retain the exact original cipher bytes; this is not product recoding.
func cmsPDFTestBERNode(n cmsPDFBERNode) []byte {
	if n.tag&32 == 0 {
		return append([]byte(nil), n.full...)
	}
	out := []byte{n.tag, 128}
	for _, c := range n.children {
		out = append(out, cmsPDFTestBERNode(c)...)
	}
	return append(out, 0, 0)
}
func cmsPDFTestBEREnvelope(t *testing.T, der []byte) []byte {
	t.Helper()
	n, err := cmsPDFBER(der)
	if err != nil {
		t.Fatal(err)
	}
	// Leave AlgorithmIdentifiers, Names and RecipientInfo fields DER. Streaming
	// CMS uses BER on the outer containers and encrypted OCTET STRING instead.
	body := n.children[1].children[0]
	eci := body.children[2]
	cipher := eci.children[2].body
	chunks := []byte{160, 128, 4, 13}
	chunks = append(chunks, cipher[:13]...)
	chunks = append(chunks, 4, byte(len(cipher)-13))
	chunks = append(chunks, cipher[13:]...)
	chunks = append(chunks, 0, 0)
	eciBER := []byte{48, 128}
	eciBER = append(eciBER, eci.children[0].full...)
	eciBER = append(eciBER, eci.children[1].full...)
	eciBER = append(eciBER, chunks...)
	eciBER = append(eciBER, 0, 0)
	bodyBER := []byte{48, 128}
	bodyBER = append(bodyBER, body.children[0].full...)
	bodyBER = append(bodyBER, body.children[1].full...)
	bodyBER = append(bodyBER, eciBER...)
	bodyBER = append(bodyBER, 0, 0)
	wrapper := append([]byte{160, 128}, bodyBER...)
	wrapper = append(wrapper, 0, 0)
	outer := append([]byte{48, 128}, n.children[0].full...)
	outer = append(outer, wrapper...)
	return append(outer, 0, 0)
}

func TestCMSEnvelopedPDFBERAndSeedOnly(t *testing.T) {
	m := cmsPDFTestIdentity(t)
	for _, length := range []int{20, 24} {
		payload := cmsPDFTestPayload()[:length]
		base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, payload)
		der, _ := base64.StdEncoding.DecodeString(base.Ciphertext)
		for _, b := range [][]byte{der, cmsPDFTestBEREnvelope(t, der)} {
			r := base
			r.Ciphertext = encoded(b)
			before := append([]byte(nil), b...)
			result, err := handle(r)
			if err != nil || result["content"] != encoded(payload) || result["outputBytes"] != length {
				t.Fatalf("length=%d BER: %v %v", length, result, err)
			}
			if !bytes.Equal(before, b) {
				t.Fatal("original mutated")
			}
		}
	}
	base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, cmsPDFTestPayload())
	der, _ := base64.StdEncoding.DecodeString(base.Ciphertext)
	ber := cmsPDFTestBEREnvelope(t, der)
	for name, b := range map[string][]byte{"missing-EOC": ber[:len(ber)-2], "extra-EOC": append(append([]byte(nil), ber...), 0, 0), "primitive-indefinite": {4, 128, 0, 0}, "stray-EOC": {48, 2, 0, 0}, "length-overflow": {48, 132, 255, 255, 255, 255}, "unknown-octet-child": {160, 3, 2, 1, 0}} {
		t.Run(name, func(t *testing.T) { r := base; r.Ciphertext = encoded(b); cmsPDFTestReject(t, r, false) })
	}
}

func TestCMSEnvelopedPDFECDHOpenSSL(t *testing.T) {
	tool := std03OpenSSL(t)
	dir := t.TempDir()
	var exported []map[string]any
	run := func(t *testing.T, args ...string) []byte {
		t.Helper()
		out, err := exec.Command(tool, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("OpenSSL %v: %v %s", args, err, out)
		}
		return out
	}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(250024), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY CMS ECDH"}, SubjectKeyId: []byte("TEST_ONLY_CMS_ECDH_SKI"), NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageKeyAgreement}
		certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPath, keyPath, inputPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "payload.bin")
		for p, data := range map[string][]byte{certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), keyPath: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), inputPath: cmsPDFTestPayload()} {
			if err = os.WriteFile(p, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		for _, hash := range []string{"sha1", "sha224", "sha256", "sha384", "sha512"} {
			for _, wrap := range []int{128, 192, 256} {
				name := fmt.Sprintf("%s-%s-wrap%d", curve.Params().Name, hash, wrap)
				t.Run(name, func(t *testing.T) {
					args := []string{"cms", "-encrypt", "-binary", "-in", inputPath, "-outform", "DER", "-aes-256-cbc", fmt.Sprintf("-aes%d-wrap", wrap), "-recip", certPath, "-keyopt", "ecdh_kdf_md:" + hash}
					der := run(t, args...)
					r := request{Command: "cmsEnvelopedDecrypt", Purpose: "pdf-pubsec", Certificate: encoded(certDER), PrivateKey: encoded(keyDER), Ciphertext: encoded(der), LearningTrace: true}
					before := append([]byte(nil), der...)
					result, err := handle(r)
					if err != nil || result["content"] != encoded(cmsPDFTestPayload()) || result["integrityProtected"] != false || result["trustChecked"] != false || !strings.HasPrefix(fmt.Sprint(result["keyEncryptionParameters"]), "ECDH(") {
						t.Fatalf("OpenSSL ECDH→native: %v %v", result, err)
					}
					if !bytes.Equal(before, der) {
						t.Fatal("original CMS changed")
					}
					cipherPath := filepath.Join(dir, "envelope.der")
					if err = os.WriteFile(cipherPath, der, 0600); err != nil {
						t.Fatal(err)
					}
					if got := run(t, "cms", "-decrypt", "-binary", "-inform", "DER", "-in", cipherPath, "-recip", certPath, "-inkey", keyPath); !bytes.Equal(got, cmsPDFTestPayload()) {
						t.Fatal("independent OpenSSL payload differs")
					}
					// All shell nesting and chunk boundaries are exercised without rewriting
					// any identifier, algorithm or cryptographic data.
					r.Ciphertext = encoded(cmsPDFTestBEREnvelope(t, der))
					if got, e := handle(r); e != nil || got["content"] != result["content"] {
						t.Fatalf("BER ECDH: %v %v", got, e)
					}
					envelope, e := cmsPDFParseEnvelope(der)
					if e != nil {
						t.Fatal(e)
					}
					kari, e := cmsPDFParseKeyAgree(envelope.recipients[0])
					if e != nil {
						t.Fatal(e)
					}
					wrapped := kari.keys[0].encrypted
					offset := bytes.Index(der, wrapped)
					if offset < 0 {
						t.Fatal("missing wrapped key")
					}
					bad := append([]byte(nil), der...)
					bad[offset+len(wrapped)-1] ^= 1
					r.Ciphertext = encoded(bad)
					cmsPDFTestReject(t, r, false)
					if hash == "sha256" && wrap == 128 {
						// Validate exact KARI version, curve point, supported algorithm,
						// private-key pairing and no learning publication on any failure.
						kariNode := envelope.recipients[0]
						for name, mutate := range map[string]func([]byte){
							"kari-version": func(b []byte) {
								at := bytes.Index(b, kariNode.children[0].full)
								b[at+len(kariNode.children[0].full)-1] = 2
							},
							"invalid-point": func(b []byte) {
								at := bytes.Index(b, kari.originator)
								for p := 1; p < len(kari.originator); p++ {
									b[at+p] = 255
								}
							},
							"unsupported-wrap": func(b []byte) {
								wrapDER := cmsPDFTestMarshal(t, kari.wrap)
								at := bytes.Index(b, wrapDER)
								b[at+len(wrapDER)-1] = 46
							},
						} {
							t.Run(name, func(t *testing.T) {
								bad := append([]byte(nil), der...)
								mutate(bad)
								r.Ciphertext = encoded(bad)
								cmsPDFTestReject(t, r, false)
							})
						}
						wrong, e := ecdsa.GenerateKey(curve, rand.Reader)
						if e != nil {
							t.Fatal(e)
						}
						wrongDER, e := x509.MarshalPKCS8PrivateKey(wrong)
						if e != nil {
							t.Fatal(e)
						}
						r.Ciphertext = encoded(der)
						r.PrivateKey = encoded(wrongDER)
						cmsPDFTestReject(t, r, false)
						r.PrivateKey = encoded(keyDER)
						// An omitted KU extension is distinct from an explicit all-zero
						// KU extension; only the latter must fail this usage constraint.
						for _, usage := range []string{"absent", "explicit-zero", "sign-only"} {
							kuTemplate := *template
							kuTemplate.KeyUsage = 0
							kuTemplate.ExtraExtensions = nil
							if usage == "explicit-zero" {
								kuTemplate.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: cmsPDFTestMarshal(t, asn1.BitString{})}}
							} else if usage == "sign-only" {
								kuTemplate.KeyUsage = x509.KeyUsageDigitalSignature
							}
							kuDER, e := x509.CreateCertificate(rand.Reader, &kuTemplate, &kuTemplate, &key.PublicKey, key)
							if e != nil {
								t.Fatal(e)
							}
							r.Certificate = encoded(kuDER)
							r.Ciphertext = encoded(der)
							if usage == "absent" {
								if got, e := handle(r); e != nil || got["content"] != encoded(cmsPDFTestPayload()) {
									t.Fatalf("no KU extension should remain usable: %v %v", got, e)
								}
							} else {
								cmsPDFTestReject(t, r, false)
							}
						}
						r.Certificate = encoded(certDER)
						traceSteps := result["learningSteps"].([]observer.Step)
						if len(traceSteps) != 4 || !bytes.Equal(sm2TraceValue(t, traceSteps, "实际20字节seed"), cmsPDFTestPayload()[:20]) || len(sm2TraceValue(t, traceSteps, "实际ECDH共享秘密Z")) != (curve.Params().BitSize+7)/8 || len(sm2TraceValue(t, traceSteps, "实际截取KEK")) != 16 {
							t.Fatal("actual ECDH execution trace missing")
						}
						// Re-wrap the actual OpenSSL-generated CEK using nonempty UKM.
						// KDF and AES wrap below are both independent OpenSSL operations.
						ecKey, e := key.ECDH()
						if e != nil {
							t.Fatal(e)
						}
						peer, e := ecKey.Curve().NewPublicKey(kari.originator)
						if e != nil {
							t.Fatal(e)
						}
						z, e := ecKey.ECDH(peer)
						if e != nil {
							t.Fatal(e)
						}
						ukm := []byte{1, 2, 3, 4, 5, 6, 7, 8}
						ukmDER := cmsPDFTestMarshal(t, ukm)
						sharedDER := cmsPDFTestMarshal(t, cmsPDFSharedInfo{KeyInfo: kari.wrap, EntityUInfo: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: ukmDER}, SuppPubInfo: asn1.RawValue{Class: 2, Tag: 2, IsCompound: true, Bytes: cmsPDFTestMarshal(t, []byte{0, 0, 0, 128})}})
						kdfText := strings.ReplaceAll(strings.TrimSpace(string(run(t, "kdf", "-keylen", "16", "-kdfopt", "digest:SHA256", "-kdfopt", "hexkey:"+hex.EncodeToString(z), "-kdfopt", "hexinfo:"+hex.EncodeToString(sharedDER), "X963KDF"))), ":", "")
						clear(z)
						kek, e := hex.DecodeString(kdfText)
						if e != nil || len(kek) != 16 {
							t.Fatal("OpenSSL KDF output", e)
						}
						cek, _, e := cmsPDFECDHUnwrap(kari, ecKey, kari.keys[0].encrypted)
						if e != nil {
							t.Fatal(e)
						}
						cekPath := filepath.Join(dir, "cek.bin")
						if e = os.WriteFile(cekPath, cek, 0600); e != nil {
							t.Fatal(e)
						}
						clear(cek)
						wrappedUKM := run(t, "enc", "-id-aes128-wrap", "-K", hex.EncodeToString(kek), "-iv", "A6A6A6A6A6A6A6A6", "-in", cekPath)
						clear(kek)
						wire := struct {
							Version    int
							Originator asn1.RawValue
							UKM        asn1.RawValue
							Algorithm  pkix.AlgorithmIdentifier
							Keys       []struct {
								RID asn1.RawValue
								Key []byte
							}
						}{Version: 3, Originator: asn1.RawValue{FullBytes: envelope.recipients[0].children[1].full}, UKM: asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: ukmDER}, Algorithm: kari.algorithm}
						wire.Keys = append(wire.Keys, struct {
							RID asn1.RawValue
							Key []byte
						}{kari.keys[0].identifier, wrappedUKM})
						var rawKARI asn1.RawValue
						asn1.Unmarshal(cmsPDFTestMarshal(t, wire), &rawKARI)
						rawKARI.FullBytes = nil
						rawKARI.Class = 2
						rawKARI.Tag = 1
						body := struct {
							Version    int
							Recipients []asn1.RawValue `asn1:"set"`
							Content    cmsPDFEncryptedContent
						}{2, []asn1.RawValue{rawKARI}, envelope.eci}
						ukmEnvelope := cmsPDFTestMarshal(t, cmsPDFContentInfo{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: cmsPDFTestMarshal(t, body)}})
						r.Ciphertext = encoded(ukmEnvelope)
						if got, e := handle(r); e != nil || got["content"] != result["content"] {
							t.Fatalf("UKM OpenSSL KDF+wrap→native: %v %v", got, e)
						}
						if e = os.WriteFile(cipherPath, ukmEnvelope, 0600); e != nil {
							t.Fatal(e)
						}
						if got := run(t, "cms", "-decrypt", "-binary", "-inform", "DER", "-in", cipherPath, "-recip", certPath, "-inkey", keyPath); !bytes.Equal(got, cmsPDFTestPayload()) {
							t.Fatal("OpenSSL UKM CMS independent decrypt")
						}
						// Corrupt CBC padding after a valid ECDH/unwrap; all three
						// internally buffered key steps must still be discarded.
						padBad := append([]byte(nil), ukmEnvelope...)
						cipherOffset := bytes.Index(padBad, envelope.eci.Content.Bytes)
						padBad[cipherOffset+len(envelope.eci.Content.Bytes)-17] ^= 128
						r.Ciphertext = encoded(padBad)
						cmsPDFTestReject(t, r, false)
						exported = append(exported, map[string]any{"name": name, "certificate": encoded(certDER), "privateKey": encoded(keyDER), "payload": encoded(cmsPDFTestPayload()), "ciphertext": encoded(der), "berCiphertext": encoded(cmsPDFTestBEREnvelope(t, der))})
					}
				})
			}
		}
		// OpenSSL-generated SKI identifiers, streaming BER, cofactor=1 with no UKM.
		for _, stream := range []bool{false, true} {
			t.Run(curve.Params().Name+fmt.Sprint("-ski-stream", stream), func(t *testing.T) {
				args := []string{"cms", "-encrypt", "-binary", "-in", inputPath, "-outform", "DER", "-aes-128-cbc", "-keyid"}
				if stream {
					args = append(args, "-stream")
				}
				args = append(args, "-recip", certPath, "-keyopt", "ecdh_kdf_md:sha256", "-keyopt", "ecdh_cofactor_mode:1")
				der := run(t, args...)
				r := request{Command: "cmsEnvelopedDecrypt", Purpose: "pdf-pubsec", Certificate: encoded(certDER), PrivateKey: encoded(keyDER), Ciphertext: encoded(der), LearningTrace: true}
				result, err := handle(r)
				if err != nil || result["content"] != encoded(cmsPDFTestPayload()) || result["recipientIdentifier"] != "subjectKeyIdentifier" {
					t.Fatalf("SKI/stream/cofactor: %v %v", result, err)
				}
			})
		}
	}
	if dest := os.Getenv("CMS_ECDH_FIXTURE_PATH"); dest != "" {
		b, err := json.MarshalIndent(map[string]any{"scope": "PUBLIC TEST ONLY. Ephemeral EC private keys; do not bundle into runtime resources or installers.", "opensslVersion": strings.TrimSpace(string(run(t, "version"))), "cases": exported}, "", "  ")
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

func TestCMSEnvelopedPDFBERASN1Limits(t *testing.T) {
	// A malformed nonminimal primitive is still rejected inside BER containers.
	for _, b := range [][]byte{{48, 128, 2, 2, 0, 1, 0, 0}, {48, 128, 4, 128, 0, 0, 0, 0}, {48, 128, 0, 0, 0, 0}} {
		if _, err := cmsPDFBER(b); err == nil {
			t.Fatalf("accepted malformed BER %x", b)
		}
	}
	b := []byte{4, 0}
	for i := 0; i < 34; i++ {
		b = append(append([]byte{48, 128}, b...), 0, 0)
	}
	if _, err := cmsPDFBER(b); err == nil {
		t.Fatal("unbounded depth")
	}
	// BER supports constructed OCTET STRING but no fabricated BIT STRING chunks.
	n, _ := cmsPDFBER([]byte{160, 128, 4, 1, 1, 4, 1, 2, 0, 0})
	if got, err := cmsPDFBEROctets(n, 128, 32); err != nil || !bytes.Equal(got, []byte{1, 2}) {
		t.Fatal("chunk join")
	}
	_ = asn1.TagSequence
}

func TestCMSEnvelopedPDFLegacyContentOpenSSL(t *testing.T) {
	tool := std03OpenSSL(t)
	m := cmsPDFTestIdentity(t)
	dir := t.TempDir()
	certPath, keyPath, inputPath, cipherPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "input.bin"), filepath.Join(dir, "cms.der")
	for p, b := range map[string][]byte{certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.certDER}), keyPath: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER})} {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(t *testing.T, args ...string) []byte {
		t.Helper()
		out, err := exec.Command(tool, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("OpenSSL %v: %v %s", args, err, out)
		}
		return out
	}
	for _, flag := range []string{"-des", "-des3", "-rc2-40", "-rc2-64", "-rc2-128", "-rc4"} {
		for _, size := range []int{20, 24} {
			t.Run(fmt.Sprintf("%s-%d", flag, size), func(t *testing.T) {
				payload := cmsPDFTestPayload()[:size]
				if err := os.WriteFile(inputPath, payload, 0600); err != nil {
					t.Fatal(err)
				}
				der := run(t, "cms", "-encrypt", "-provider", "default", "-provider", "legacy", "-binary", "-in", inputPath, "-outform", "DER", flag, certPath)
				r := request{Command: "cmsEnvelopedDecrypt", Purpose: "pdf-pubsec", Certificate: encoded(m.certDER), PrivateKey: encoded(m.keyDER), Ciphertext: encoded(der), LearningTrace: true}
				result, err := handle(r)
				if err != nil || result["content"] != encoded(payload) || result["outputBytes"] != size || result["integrityProtected"] != false {
					parsed, _ := cmsPDFParseEnvelope(der)
					t.Fatalf("legacy OpenSSL→native %v %v parameters=%x", result, err, parsed.eci.Algorithm.Parameters.FullBytes)
				}
				if err = os.WriteFile(cipherPath, der, 0600); err != nil {
					t.Fatal(err)
				}
				if got := run(t, "cms", "-decrypt", "-provider", "default", "-provider", "legacy", "-binary", "-inform", "DER", "-in", cipherPath, "-recip", certPath, "-inkey", keyPath); !bytes.Equal(got, payload) {
					t.Fatal("independent legacy CMS mismatch")
				}
				env, e := cmsPDFParseEnvelope(der)
				if e != nil {
					t.Fatal(e)
				}
				if flag != "-rc4" {
					offset := bytes.Index(der, env.eci.Content.Bytes)
					if offset < 0 {
						t.Fatal("cipher offset")
					}
					bad := append([]byte(nil), der...)
					bad[offset+len(env.eci.Content.Bytes)-9] ^= 128
					r.Ciphertext = encoded(bad)
					cmsPDFTestReject(t, r, false)
				}
				// A valid-length RC4 plaintext has no tag. Do not claim tamper detection.
				// Every profile still rejects a wrong private key or malformed parameters.
				wrong := cmsPDFTestIdentity(t)
				r.PrivateKey = encoded(wrong.keyDER)
				r.Ciphertext = encoded(der)
				cmsPDFTestReject(t, r, false)
			})
		}
	}
	for _, params := range []struct {
		version int
		iv      []byte
	}{{-1, make([]byte, 8)}, {0, make([]byte, 8)}, {128, make([]byte, 8)}, {256, make([]byte, 8)}, {58, make([]byte, 7)}} {
		alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}, Parameters: asn1.RawValue{FullBytes: cmsPDFTestMarshal(t, struct {
			Version int
			IV      []byte
		}{params.version, params.iv})}}
		if _, err := cmsPDFContentPlan(alg, make([]byte, 32)); err == nil {
			t.Fatal("invalid RC2 parameters accepted")
		}
	}
	if _, err := cmsPDFContentPlan(pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 4}, Parameters: asn1.RawValue{FullBytes: []byte{4, 1, 0}}}, make([]byte, 24)); err == nil {
		t.Fatal("RC4 nonempty parameters")
	}
}

func TestCMSEnvelopedPDFRC2IndependentKeyLength(t *testing.T) {
	decode := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	// Published RFC2268 section5 values include 1/7/16 supplied bytes with the
	// same 64 effective bits. They are not internal encrypt/decrypt roundtrips.
	for _, v := range []struct {
		key, cipher string
		bits        int
	}{{"88", "61a8a244adacccf0", 64}, {"88bca90e90875a", "6ccf4308974c267f", 64}, {"88bca90e90875a7f0f79c384627bafb2", "1a807d272bbe5db1", 64}, {"88bca90e90875a7f0f79c384627bafb2", "2269552ab0f85ca6", 128}} {
		block, e := pkcs.NewCMSRC2Cipher(decode(v.key), v.bits)
		if e != nil {
			t.Fatal(e)
		}
		out := make([]byte, 8)
		block.Decrypt(out, decode(v.cipher))
		if !bytes.Equal(out, make([]byte, 8)) {
			t.Fatalf("RFC2268 length=%d bits=%d got=%x", len(v.key)/2, v.bits, out)
		}
	}
	node, e := exec.LookPath("node")
	if e != nil {
		t.Fatal("Independent Forge RC2 test requires existing Node.js", e)
	}
	forgePath, e := filepath.Abs(filepath.Join("..", "..", "prototype", "offline-crypto-tool", "vendor", "forge.min.js"))
	if e != nil {
		t.Fatal(e)
	}
	key := decode("88bca90e90875a7f0f79c384627bafb2")
	iv := decode("0102030405060708")
	payload := cmsPDFTestPayload()
	script := `globalThis.window=globalThis;const f=require(process.argv[1]);const c=f.rc2.createEncryptionCipher(f.util.hexToBytes(process.argv[2]),64);c.start(f.util.hexToBytes(process.argv[3]));c.update(f.util.createBuffer(f.util.hexToBytes(process.argv[4])));if(!c.finish())process.exit(2);process.stdout.write(c.output.toHex());`
	out, e := exec.Command(node, "-e", script, forgePath, hex.EncodeToString(key), hex.EncodeToString(iv), hex.EncodeToString(payload)).CombinedOutput()
	if e != nil {
		t.Fatalf("Independent Forge RC2: %v %s", e, out)
	}
	encrypted := decode(string(out))
	m := cmsPDFTestIdentity(t)
	base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, payload)
	w, envelope := cmsPDFTestOpen(t, base)
	envelope.Recipients[0].EncryptedKey, e = rsa.EncryptPKCS1v15(rand.Reader, &m.key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	envelope.EncryptedContent.Algorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}, Parameters: asn1.RawValue{FullBytes: cmsPDFTestMarshal(t, struct {
		Version int
		IV      []byte
	}{120, iv})}}
	envelope.EncryptedContent.Content = asn1.RawValue{Class: 2, Tag: 0, Bytes: encrypted}
	r := cmsPDFTestWrite(t, base, w, envelope)
	r.LearningTrace = true
	result, e := handle(r)
	if e != nil || result["content"] != encoded(payload) {
		t.Fatalf("Forge 16-byte-key/64-effective-bit full CMS: %v %v", result, e)
	}
	tool := std03OpenSSL(t)
	dir := t.TempDir()
	cipherPath, keyPath, certPath := filepath.Join(dir, "cms.der"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	der, _ := base64.StdEncoding.DecodeString(r.Ciphertext)
	for p, b := range map[string][]byte{cipherPath: der, keyPath: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: m.keyDER}), certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.certDER})} {
		if e = os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	independent, e := exec.Command(tool, "cms", "-decrypt", "-provider", "default", "-provider", "legacy", "-binary", "-inform", "DER", "-in", cipherPath, "-recip", certPath, "-inkey", keyPath).CombinedOutput()
	if e != nil || !bytes.Equal(independent, payload) {
		t.Fatalf("OpenSSL full CMS independent mismatched key length: %v %x", e, independent)
	}
	envelope.Recipients[0].EncryptedKey, e = rsa.EncryptPKCS1v15(rand.Reader, &m.key.PublicKey, make([]byte, 17))
	if e != nil {
		t.Fatal(e)
	}
	r = cmsPDFTestWrite(t, base, w, envelope)
	cmsPDFTestReject(t, r, false)
}
