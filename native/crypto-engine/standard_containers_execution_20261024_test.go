package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/smx509"
)

func std03Call(t *testing.T, req request) map[string]any {
	t.Helper()
	req.Command = "standardContainer2026"
	r, e := handle(req)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func std03Fail(t *testing.T, req request) {
	t.Helper()
	req.Command = "standardContainer2026"
	r, e := handle(req)
	if e == nil || r != nil {
		t.Fatal("invalid container operation returned success/result", req.Purpose)
	}
}
func std03Decode(t *testing.T, s string) []byte {
	t.Helper()
	b, e := base64.StdEncoding.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func std03Marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, e := asn1.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func std03ExtraOuter(t *testing.T, s string) string {
	t.Helper()
	var raw asn1.RawValue
	if _, e := asn1.Unmarshal(std03Decode(t, s), &raw); e != nil {
		t.Fatal(e)
	}
	raw.FullBytes = nil
	raw.Bytes = append(append([]byte{}, raw.Bytes...), 5, 0)
	return encoded(std03Marshal(t, raw))
}

type std03SM2Material struct {
	key        *sm2.PrivateKey
	cert       *smx509.Certificate
	privateDER []byte
}

func std03SM2(t *testing.T, serial int64) std03SM2Material {
	t.Helper()
	key, e := sm2.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &smx509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY STD03"}, NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, e := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := smx509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	privateDER, e := smx509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return std03SM2Material{key, cert, privateDER}
}
func std03OpenSSL(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("OPENSSL"); p != "" {
		return p
	}
	if p, e := exec.LookPath("openssl"); e == nil {
		return p
	}
	p := `C:\Program Files\Git\usr\bin\openssl.exe`
	if _, e := os.Stat(p); e == nil {
		return p
	}
	t.Skip("OpenSSL not available: independent interoperation not executed")
	return ""
}

func TestSTD03EncryptedDataOpenSSLAndNegative(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := []byte("fedcba9876543210")
	plain := []byte("PUBLIC TEST ONLY independent SM4-CBC content")
	for _, family := range []string{"SM2", "SM9"} {
		for _, mode := range []string{"CBC", "GCM", "CCM"} {
			t.Run(family+"/"+mode, func(t *testing.T) {
				nonce := iv
				if mode != "CBC" {
					nonce = iv[:12]
				}
				create := request{ParameterSet: family, Purpose: "encrypted-create", Context: mode, Key: encoded(key), IV: encoded(nonce), Input: encoded(plain), inputPresent: true, LearningTrace: true}
				sealed := std03Call(t, create)
				open := request{ParameterSet: family, Purpose: "encrypted-open", Key: encoded(key), Ciphertext: sealed["ciphertext"].(string), LearningTrace: true}
				opened := std03Call(t, open)
				if opened["plaintext"] != encoded(plain) || opened["authenticated"] != (mode != "CBC") {
					t.Fatal("wrong output or authentication boundary")
				}
				bad := open
				bad.Ciphertext = std03ExtraOuter(t, open.Ciphertext)
				std03Fail(t, bad)
				bad = open
				bad.ParameterSet = map[string]string{"SM2": "SM9", "SM9": "SM2"}[family]
				std03Fail(t, bad)
				inner, e := openContentInfo2026(std03Decode(t, open.Ciphertext), containerOID2026(family, 5))
				if e != nil {
					t.Fatal(e)
				}
				var ct []byte
				if family == "SM2" {
					var body encryptedDataSM2_2026
					if e = strictDER2026(inner, &body, "test"); e != nil {
						t.Fatal(e)
					}
					ct = append([]byte{}, body.Content.Encrypted...)
					body.Version = 1
					der, _ := wrapContentInfo2026(containerOID2026(family, 5), body)
					bad = open
					bad.Ciphertext = encoded(der)
					std03Fail(t, bad)
					body.Version = 2
					body.Content.Encrypted[len(body.Content.Encrypted)-1] ^= 1
					der, _ = wrapContentInfo2026(containerOID2026(family, 5), body)
					if mode != "CBC" {
						bad = open
						bad.Ciphertext = encoded(der)
						std03Fail(t, bad)
					}
				} else {
					var body encryptedDataSM9_2026
					if e = strictDER2026(inner, &body, "test"); e != nil {
						t.Fatal(e)
					}
					ct = append([]byte{}, body.Content.Encrypted...)
					body.Version = 1
					der, _ := wrapContentInfo2026(containerOID2026(family, 5), body)
					bad = open
					bad.Ciphertext = encoded(der)
					std03Fail(t, bad)
					body.Version = 2
					body.Content.Encrypted[len(body.Content.Encrypted)-1] ^= 1
					der, _ = wrapContentInfo2026(containerOID2026(family, 5), body)
					if mode != "CBC" {
						bad = open
						bad.Ciphertext = encoded(der)
						std03Fail(t, bad)
					}
				}
				// CBC is checked against a separate OpenSSL implementation, not only
				// our own encrypt/decrypt round trip. Independent DER construction
				// feeds OpenSSL ciphertext into the production container decoder.
				if mode == "CBC" {
					t.Run("independent-openssl", func(t *testing.T) {
						cmd := exec.Command(std03OpenSSL(t), "enc", "-sm4-cbc", "-K", hex.EncodeToString(key), "-iv", hex.EncodeToString(iv), "-nosalt")
						cmd.Stdin = bytes.NewReader(plain)
						external, e := cmd.Output()
						if e != nil {
							t.Fatal(e)
						}
						if !bytes.Equal(external, ct) {
							t.Fatal("SM4-CBC differs from OpenSSL")
						}
						alg := pkix.AlgorithmIdentifier{Algorithm: sm4CBCOID2026, Parameters: asn1.RawValue{FullBytes: std03Marshal(t, iv)}}
						// Independent anonymous ASN.1 type; SM9 ciphertext is tag [2].
						var externalBody []byte
						if family == "SM2" {
							externalBody = std03Marshal(t, struct {
								Version int
								Content struct {
									Type       asn1.ObjectIdentifier
									Algorithm  pkix.AlgorithmIdentifier
									Ciphertext []byte `asn1:"tag:0"`
								}
							}{2, struct {
								Type       asn1.ObjectIdentifier
								Algorithm  pkix.AlgorithmIdentifier
								Ciphertext []byte `asn1:"tag:0"`
							}{containerOID2026(family, 1), alg, external}})
						} else {
							externalBody = std03Marshal(t, struct {
								Version int
								Content struct {
									Type       asn1.ObjectIdentifier
									Algorithm  pkix.AlgorithmIdentifier
									Ciphertext []byte `asn1:"tag:2"`
								}
							}{2, struct {
								Type       asn1.ObjectIdentifier
								Algorithm  pkix.AlgorithmIdentifier
								Ciphertext []byte `asn1:"tag:2"`
							}{containerOID2026(family, 1), alg, external}})
						}
						der := std03Marshal(t, auth2026Wrapper{containerOID2026(family, 5), asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: externalBody}})
						bad = open
						bad.Ciphertext = encoded(der)
						if std03Call(t, bad)["plaintext"] != encoded(plain) {
							t.Fatal("independent DER/content failed")
						}
					})
				}
				create.Input = ""
				sealed = std03Call(t, create)
				open.Ciphertext = sealed["ciphertext"].(string)
				if std03Call(t, open)["plaintext"] != "" {
					t.Fatal("empty plaintext changed")
				}
			})
		}
	}
	std03Fail(t, request{ParameterSet: "SM2", Purpose: "encrypted-create", Key: encoded(key)})
	std03Fail(t, request{ParameterSet: "SM2", Purpose: "encrypted-create", Key: encoded(key[:15]), inputPresent: true})
}

func TestSTD03SM2SignedEnvelopeAndOpenSSL(t *testing.T) {
	signer, recipient, wrong := std03SM2(t, 3001), std03SM2(t, 3002), std03SM2(t, 3003)
	plain := []byte("PUBLIC TEST ONLY signed and encrypted SM2 content")
	for _, mode := range []string{"CBC", "GCM", "CCM"} {
		t.Run(mode, func(t *testing.T) {
			create := request{ParameterSet: "SM2", Purpose: "signed-envelope-create", Context: mode, Certificate: encoded(signer.cert.Raw), PrivateKey: encoded(signer.privateDER), RecipientCertificate: encoded(recipient.cert.Raw), Input: encoded(plain), inputPresent: true}
			sealed := std03Call(t, create)
			open := request{ParameterSet: "SM2", Purpose: "signed-envelope-open", Certificate: encoded(recipient.cert.Raw), PrivateKey: encoded(recipient.privateDER), Ciphertext: sealed["ciphertext"].(string), LearningTrace: true}
			opened := std03Call(t, open)
			if opened["plaintext"] != encoded(plain) || opened["signatureVerified"] != true || opened["trustChecked"] != false {
				t.Fatal("wrong signature/trust result")
			}
			bad := open
			bad.Ciphertext = std03ExtraOuter(t, open.Ciphertext)
			std03Fail(t, bad)
			bad = open
			bad.PrivateKey = encoded(wrong.privateDER)
			std03Fail(t, bad)
			inner, _ := openContentInfo2026(std03Decode(t, open.Ciphertext), pkcs7.SM2OIDSignedEnvelopedData)
			var body sm2SignedEnvelope2026
			if e := strictDER2026(inner, &body, "test"); e != nil {
				t.Fatal(e)
			}
			if mode == "CBC" {
				t.Run("independent-openssl-signature", func(t *testing.T) {
					dir := t.TempDir()
					pub, e := smx509.MarshalPKIXPublicKey(signer.cert.PublicKey)
					if e != nil {
						t.Fatal(e)
					}
					attrs, e := asn1.MarshalWithParams(body.Signers[0].Attributes, "set")
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(dir, "public.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0600); e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(dir, "attrs.der"), attrs, 0600); e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(dir, "signature.der"), body.Signers[0].Signature, 0600); e != nil {
						t.Fatal(e)
					}
					cmd := exec.Command(std03OpenSSL(t), "pkeyutl", "-verify", "-pubin", "-inkey", filepath.Join(dir, "public.pem"), "-rawin", "-digest", "sm3", "-pkeyopt", "distid:1234567812345678", "-in", filepath.Join(dir, "attrs.der"), "-sigfile", filepath.Join(dir, "signature.der"))
					out, e := cmd.CombinedOutput()
					if e != nil {
						t.Fatalf("OpenSSL SM2 signature: %v %s", e, out)
					}
				})
			}
			body.Signers[0].Signature[len(body.Signers[0].Signature)-1] ^= 1
			der, _ := wrapContentInfo2026(pkcs7.SM2OIDSignedEnvelopedData, body)
			bad = open
			bad.Ciphertext = encoded(der)
			std03Fail(t, bad)
			body.Signers[0].Version = 1
			der, _ = wrapContentInfo2026(pkcs7.SM2OIDSignedEnvelopedData, body)
			bad.Ciphertext = encoded(der)
			std03Fail(t, bad)
			create.Input = ""
			sealed = std03Call(t, create)
			open.Ciphertext = sealed["ciphertext"].(string)
			if std03Call(t, open)["plaintext"] != "" {
				t.Fatal("empty signed content changed")
			}
		})
	}
}

func TestSTD03SM9SignedEnvelopeProtection(t *testing.T) {
	sm, e := sm9.GenerateSignMasterKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	em, e := sm9.GenerateEncryptMasterKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	sid, rid := []byte("TEST_ONLY signer"), []byte("TEST_ONLY recipient")
	su, e := sm.GenerateUserKey(sid, 1)
	if e != nil {
		t.Fatal(e)
	}
	ru, e := em.GenerateUserKey(rid, 3)
	if e != nil {
		t.Fatal(e)
	}
	smp, _ := sm.PublicKey().MarshalASN1()
	emp, _ := em.PublicKey().MarshalASN1()
	sup, _ := su.MarshalASN1()
	rup, _ := ru.MarshalASN1()
	plain := []byte("PUBLIC TEST ONLY SM9 signature coverage")
	for _, version := range []int{1, 2} {
		for _, mode := range []string{"CBC", "GCM", "CCM"} {
			t.Run(mode+"/v"+string(rune('0'+version)), func(t *testing.T) {
				create := request{ParameterSet: "SM9", Purpose: "signed-envelope-create", Context: mode, ContainerVersion: version, MasterPublic: encoded(smp), EncryptionMasterPublic: encoded(emp), UserPrivate: encoded(sup), Identity: encoded(sid), PeerIdentity: encoded(rid), Input: encoded(plain), inputPresent: true, LearningTrace: true}
				sealed := std03Call(t, create)
				open := request{ParameterSet: "SM9", Purpose: "signed-envelope-open", MasterPublic: encoded(smp), UserPrivate: encoded(rup), Identity: encoded(rid), Ciphertext: sealed["ciphertext"].(string), LearningTrace: true}
				opened := std03Call(t, open)
				if opened["plaintext"] != encoded(plain) || opened["signatureVerified"] != true || opened["trustChecked"] != false {
					t.Fatal("wrong SM9 signature/trust result")
				}
				inner, _ := openContentInfo2026(std03Decode(t, open.Ciphertext), containerOID2026("SM9", 4))
				var body sm9SignedEnvelope2026
				if e = strictDER2026(inner, &body, "test"); e != nil {
					t.Fatal(e)
				}
				// Independently compute the exact required input with a separate
				// anonymous recipient SET encoding; verify through the primitive.
				input := plain
				if version == 2 {
					set, e := asn1.MarshalWithParams(body.Recipients, "set")
					if e != nil {
						t.Fatal(e)
					}
					content := std03Marshal(t, body.Content)
					input = append(set, content...)
				}
				signedAttrs, e := asn1.MarshalWithParams(body.Signers[0].Attributes, "set")
				if e != nil {
					t.Fatal(e)
				}
				if !sm9.VerifyASN1(sm.PublicKey(), sid, 1, signedAttrs, std03Marshal(t, body.Signers[0].Signature)) {
					t.Fatal("direct primitive rejects actual signed attributes")
				}
				materials, e := parseSM9Signed2026(std03Marshal(t, auth2026Wrapper{sm9SignedOID2026, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: std03Marshal(t, sm9SignedBody2026{Version: 2, Digests: body.Digests, Content: sm9Encap2026{Type: sm9DataOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: std03Marshal(t, input)}}, Signers: body.Signers})}}), nil)
				if e != nil || len(materials) != 1 {
					t.Fatal("exact v1/v2 digest protection mismatch", e)
				}
				bad := open
				bad.Ciphertext = std03ExtraOuter(t, open.Ciphertext)
				std03Fail(t, bad)
				body.Content.Encrypted[0] ^= 1
				der, _ := wrapContentInfo2026(containerOID2026("SM9", 4), body)
				bad = open
				bad.Ciphertext = encoded(der)
				std03Fail(t, bad)
				body.Version = 3
				der, _ = wrapContentInfo2026(containerOID2026("SM9", 4), body)
				bad.Ciphertext = encoded(der)
				std03Fail(t, bad)
				create.Input = ""
				sealed = std03Call(t, create)
				open.Ciphertext = sealed["ciphertext"].(string)
				if std03Call(t, open)["plaintext"] != "" {
					t.Fatal("empty SM9 signed content changed")
				}
			})
		}
	}
}

func TestSTD03AgreementActualAndPublished(t *testing.T) {
	a, b := std03SM2(t, 4001), std03SM2(t, 4002)
	req := request{ParameterSet: "SM2", Purpose: "agreement-create", UserPrivate: encoded(a.privateDER), PeerUserPrivate: encoded(b.privateDER), Certificate: encoded(a.cert.Raw), PeerCertificate: encoded(b.cert.Raw), Identity: encoded([]byte("TEST_ONLY Alice")), PeerIdentity: encoded([]byte("TEST_ONLY Bob")), Length: 32, LearningTrace: true}
	for _, family := range []string{"SM2", "SM9"} {
		t.Run(family, func(t *testing.T) {
			if family == "SM9" {
				m, e := sm9.GenerateEncryptMasterKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				ap, e := m.GenerateUserKey([]byte("TEST_ONLY Alice"), 2)
				if e != nil {
					t.Fatal(e)
				}
				bp, e := m.GenerateUserKey([]byte("TEST_ONLY Bob"), 2)
				if e != nil {
					t.Fatal(e)
				}
				ad, _ := ap.MarshalASN1()
				bd, _ := bp.MarshalASN1()
				mp, _ := m.PublicKey().MarshalASN1()
				req.ParameterSet = family
				req.UserPrivate, req.PeerUserPrivate, req.MasterPublic = encoded(ad), encoded(bd), encoded(mp)
			}
			result := std03Call(t, req)
			if result["confirmed"] != true || len(std03Decode(t, result["key"].(string))) != 32 {
				t.Fatal("real agreement not confirmed")
			}
			for i, name := range []string{"initiatorInfo", "responderInfo"} {
				inspected := std03Call(t, request{ParameterSet: family, Purpose: "agreement-inspect", Input: result[name].(string)})
				point := "tempPublicA"
				if i == 1 {
					point = "tempPublicB"
				}
				if inspected["confirmed"] != false || inspected["tempPublic"] != result[point] || inspected["normativeEncoding"] != true {
					t.Fatal("inspection claimed agreement or lost actual temp point")
				}
				if family == "SM9" && inspected["hid"] != encoded([]byte{2}) {
					t.Fatal("actual hid02 was silently changed to wire DEFAULT03")
				}
			}
			if family == "SM2" {
				inner, _ := openContentInfo2026(std03Decode(t, result["initiatorInfo"].(string)), containerOID2026("SM2", 6))
				var body sm2AgreementInfo2026
				if e := strictDER2026(inner, &body, "test"); e != nil {
					t.Fatal(e)
				}
				body.Certificate.FullBytes = nil
				body.Certificate.Class = 2
				body.Certificate.Tag = 0
				der, _ := wrapContentInfo2026(containerOID2026("SM2", 6), body)
				r := std03Call(t, request{ParameterSet: "SM2", Purpose: "agreement-inspect", Input: encoded(der)})
				if r["normativeEncoding"] != false || r["compatibility"] != "GB/T35275-2026-A.6-implicit-certificate" {
					t.Fatal("annex certificate compatibility hidden")
				}
			}
			std03Fail(t, request{ParameterSet: family, Purpose: "agreement-inspect", Input: std03ExtraOuter(t, result["initiatorInfo"].(string))})
			bad := req
			bad.PeerUserPrivate = req.UserPrivate
			std03Fail(t, bad)
		})
	}
	// Exact point/Identifier fields and INTEGER 3 from the published B.5
	// dump (physical PDF pp. 26-27). Only structural inspection is asserted;
	// the example contains no private scalars or confirmation transcript.
	point, _ := hex.DecodeString("041de97b02620ffea228fce0a5d95fed526caf34359ad0c4ec18cba4d8b7ef25286bc952f317e4d8679c042eefb2e9fa217a594413a5607cc3a1adfd01ff586dbd")
	identifier := func(uid string, serial int) []byte {
		return std03Marshal(t, struct {
			Version int
			Kind    asn1.ObjectIdentifier
			Alias   string `asn1:"utf8"`
			Data    []byte
			Serial  asn1.RawValue
			Start   asn1.RawValue
			End     asn1.RawValue
		}{0, asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302}, "SM9", []byte(uid), asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: std03Marshal(t, serial)}, asn1.RawValue{Tag: 24, Bytes: []byte("20241105160442+0800")}, asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: std03Marshal(t, asn1.RawValue{Tag: 24, Bytes: []byte("20241205160442+0800")})}})
	}
	der, e := wrapContentInfo2026(containerOID2026("SM9", 6), sm9AgreementInfo2026{Version: 2, Temporary: asn1.BitString{Bytes: point, BitLength: 520}, Initiator: identifier("alice@example.com", 1000), Responder: identifier("bob@example.com", 1001), HID: asn1.RawValue{FullBytes: []byte{2, 1, 3}}})
	if e != nil {
		t.Fatal(e)
	}
	// The informative B.5 point as printed does not satisfy the pinned
	// standard SM9 curve. Do not turn off point validation to make the
	// example pass. Retain it as an independent rejection fixture.
	if len(der) != 277 {
		t.Fatalf("B.5 transcription length differs from printed 0x111 content: %d", len(der))
	}
	invalidPointResult, invalidPointErr := handle(request{Command: "standardContainer2026", ParameterSet: "SM9", Purpose: "agreement-inspect", Input: encoded(der)})
	if invalidPointErr == nil || invalidPointResult != nil || !strings.Contains(invalidPointErr.Error(), "malformed point") {
		t.Fatalf("published point rejection: %v", invalidPointErr)
	}
	// Independent field equation check, separate from the production parser.
	p, _ := new(big.Int).SetString("b640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457d", 16)
	x, y := new(big.Int).SetBytes(point[1:33]), new(big.Int).SetBytes(point[33:])
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, p)
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, big.NewInt(5))
	rhs.Mod(rhs, p)
	if lhs.Cmp(rhs) == 0 {
		t.Fatal("independent equation unexpectedly validates the transcribed B.5 point")
	}
	// Separately test the explicitly documented B.5 integer-hid import
	// compatibility using the independently published SM9 generator P1.
	// This is a structure fixture, not a complete exchange transcript.
	point, _ = hex.DecodeString("0493de051d62bf718ff5ed0704487d01d6e1e4086909dc3280e8c4e4817c66dddd21fe8dda4f21e607631065125c395bbc1c1c00cbfa6024350c464cd70a3ea616")
	der, e = wrapContentInfo2026(containerOID2026("SM9", 6), sm9AgreementInfo2026{Version: 2, Temporary: asn1.BitString{Bytes: point, BitLength: 520}, Initiator: identifier("alice@example.com", 1000), Responder: identifier("bob@example.com", 1001), HID: asn1.RawValue{FullBytes: []byte{2, 1, 3}}})
	if e != nil {
		t.Fatal(e)
	}
	r := std03Call(t, request{ParameterSet: "SM9", Purpose: "agreement-inspect", Input: encoded(der)})
	if r["normativeEncoding"] != false || r["compatibility"] != "GB/T47471-2026-B.5-integer-hid" || r["hid"] != encoded([]byte{3}) || r["confirmed"] != false {
		t.Fatal("published B.5 boundary not explicit")
	}
}

// Optional UI fixture is ephemeral PUBLIC TEST ONLY material. It is never
// written to formal resources and normal test runs do not create it.
func TestSTD03ExportUIFixture(t *testing.T) {
	path := os.Getenv("STD03_FIXTURE_PATH")
	if path == "" {
		t.Skip("UI fixture export not requested")
	}
	a, b := std03SM2(t, 5001), std03SM2(t, 5002)
	sm, e := sm9.GenerateSignMasterKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	em, e := sm9.GenerateEncryptMasterKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	sid, rid := []byte("PUBLIC_TEST_ONLY_signer"), []byte("PUBLIC_TEST_ONLY_recipient")
	su, e := sm.GenerateUserKey(sid, 1)
	if e != nil {
		t.Fatal(e)
	}
	ru, e := em.GenerateUserKey(rid, 3)
	if e != nil {
		t.Fatal(e)
	}
	au, e := em.GenerateUserKey(sid, 2)
	if e != nil {
		t.Fatal(e)
	}
	bu, e := em.GenerateUserKey(rid, 2)
	if e != nil {
		t.Fatal(e)
	}
	smp, _ := sm.PublicKey().MarshalASN1()
	emp, _ := em.PublicKey().MarshalASN1()
	sup, _ := su.MarshalASN1()
	rup, _ := ru.MarshalASN1()
	aup, _ := au.MarshalASN1()
	bup, _ := bu.MarshalASN1()
	fixture := map[string]any{"notice": "PUBLIC TEST ONLY ephemeral material. Never include in application resources, installers, or a trust store.", "sm2A": map[string]string{"certificate": encoded(a.cert.Raw), "privateKey": encoded(a.privateDER)}, "sm2B": map[string]string{"certificate": encoded(b.cert.Raw), "privateKey": encoded(b.privateDER)}, "sm9": map[string]string{"masterPublic": encoded(smp), "encryptionMasterPublic": encoded(emp), "signerPrivate": encoded(sup), "recipientPrivate": encoded(rup), "agreementA": encoded(aup), "agreementB": encoded(bup), "signerIdentity": encoded(sid), "recipientIdentity": encoded(rid)}, "key": encoded([]byte("0123456789abcdef")), "iv": encoded([]byte("fedcba9876543210"))}
	data, e := json.MarshalIndent(fixture, "", "  ")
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
