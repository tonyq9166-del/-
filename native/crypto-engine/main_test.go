package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func requireString(t *testing.T, data map[string]any, key string) string {
	t.Helper()
	value, ok := data[key].(string)
	if !ok || value == "" {
		t.Fatalf("%s is missing or not a non-empty string: %#v", key, data[key])
	}
	return value
}

func requireBool(t *testing.T, data map[string]any, key string) bool {
	t.Helper()
	value, ok := data[key].(bool)
	if !ok {
		t.Fatalf("%s is missing or not a bool: %#v", key, data[key])
	}
	return value
}

func requireDecoded(t *testing.T, value, label string) []byte {
	t.Helper()
	decoded, err := decode(value, label)
	if err != nil {
		t.Fatalf("decode %s: %v", label, err)
	}
	return decoded
}

func TestHandleRejectsUnknownCommand(t *testing.T) {
	if _, err := handle(request{Command: "notSupported"}); err == nil {
		t.Fatal("unknown native command must fail")
	}
}

func TestZUCCommandKnownVectorAndRoundTrip(t *testing.T) {
	key := []byte("change this pass")
	iv := []byte("change this pass")
	macData, err := handle(request{
		Command: "zucMac",
		Key:     encoded(key),
		IV:      encoded(iv),
		Input:   encoded([]byte("hello world\n")),
	})
	if err != nil {
		t.Fatalf("zucMac: %v", err)
	}
	if got := requireDecoded(t, requireString(t, macData, "output"), "ZUC MAC"); !bytes.Equal(got, []byte{0xc4, 0x3c, 0xd2, 0x6a}) {
		t.Fatalf("unexpected ZUC known vector: %x", got)
	}

	plaintext := []byte("ZUC command round trip")
	cipherData, err := handle(request{Command: "zucCrypt", Key: encoded(key), IV: encoded(iv), Input: encoded(plaintext)})
	if err != nil {
		t.Fatalf("zucCrypt encrypt: %v", err)
	}
	ciphertext := requireString(t, cipherData, "output")
	plainData, err := handle(request{Command: "zucCrypt", Key: encoded(key), IV: encoded(iv), Input: ciphertext})
	if err != nil {
		t.Fatalf("zucCrypt decrypt: %v", err)
	}
	if got := requireDecoded(t, requireString(t, plainData, "output"), "ZUC plaintext"); !bytes.Equal(got, plaintext) {
		t.Fatalf("ZUC round trip mismatch: %x", got)
	}

	if _, err := handle(request{Command: "zucCrypt", Key: encoded([]byte("short")), IV: encoded(iv), Input: encoded(plaintext)}); err == nil {
		t.Fatal("ZUC must reject an invalid key length")
	}
}

func TestSM9SignVerifyAndTamper(t *testing.T) {
	identity := encoded([]byte("signer@example.test"))
	message := encoded([]byte("SM9 signed message"))

	master, err := handle(request{Command: "sm9GenerateMaster", Purpose: "sign"})
	if err != nil {
		t.Fatalf("generate SM9 signing master: %v", err)
	}
	user, err := handle(request{
		Command:       "sm9GenerateUser",
		Purpose:       "sign",
		MasterPrivate: requireString(t, master, "privateKey"),
		Identity:      identity,
	})
	if err != nil {
		t.Fatalf("generate SM9 signing user: %v", err)
	}
	signature, err := handle(request{
		Command:     "sm9Sign",
		UserPrivate: requireString(t, user, "userPrivate"),
		Input:       message,
	})
	if err != nil {
		t.Fatalf("SM9 sign: %v", err)
	}
	verifyRequest := request{
		Command:      "sm9Verify",
		MasterPublic: requireString(t, master, "publicKey"),
		Identity:     identity,
		Input:        message,
		Signature:    requireString(t, signature, "signature"),
	}
	verified, err := handle(verifyRequest)
	if err != nil {
		t.Fatalf("SM9 verify: %v", err)
	}
	if !requireBool(t, verified, "verified") {
		t.Fatal("SM9 valid signature was rejected")
	}

	verifyRequest.Input = encoded([]byte("tampered SM9 message"))
	tampered, err := handle(verifyRequest)
	if err != nil {
		t.Fatalf("SM9 tamper verify: %v", err)
	}
	if requireBool(t, tampered, "verified") {
		t.Fatal("SM9 tampered message was accepted")
	}
}

func TestSM9EncryptDecryptWrapAndAgreement(t *testing.T) {
	master, err := handle(request{Command: "sm9GenerateMaster", Purpose: "encrypt"})
	if err != nil {
		t.Fatalf("generate SM9 encryption master: %v", err)
	}
	identity := encoded([]byte("recipient@example.test"))
	user, err := handle(request{
		Command:       "sm9GenerateUser",
		Purpose:       "encrypt",
		MasterPrivate: requireString(t, master, "privateKey"),
		Identity:      identity,
	})
	if err != nil {
		t.Fatalf("generate SM9 encryption user: %v", err)
	}
	plaintext := []byte("SM9 confidential message")
	cipherData, err := handle(request{
		Command:      "sm9Encrypt",
		MasterPublic: requireString(t, master, "publicKey"),
		Identity:     identity,
		Input:        encoded(plaintext),
	})
	if err != nil {
		t.Fatalf("SM9 encrypt: %v", err)
	}
	plainData, err := handle(request{
		Command:     "sm9Decrypt",
		UserPrivate: requireString(t, user, "userPrivate"),
		Identity:    identity,
		Ciphertext:  requireString(t, cipherData, "ciphertext"),
	})
	if err != nil {
		t.Fatalf("SM9 decrypt: %v", err)
	}
	if got := requireDecoded(t, requireString(t, plainData, "plaintext"), "SM9 plaintext"); !bytes.Equal(got, plaintext) {
		t.Fatalf("SM9 round trip mismatch: %x", got)
	}

	wrapped, err := handle(request{
		Command:      "sm9Wrap",
		MasterPublic: requireString(t, master, "publicKey"),
		Identity:     identity,
		Length:       32,
	})
	if err != nil {
		t.Fatalf("SM9 wrap: %v", err)
	}
	unwrapped, err := handle(request{
		Command:     "sm9Unwrap",
		UserPrivate: requireString(t, user, "userPrivate"),
		Identity:    identity,
		Capsule:     requireString(t, wrapped, "capsule"),
		Length:      32,
	})
	if err != nil {
		t.Fatalf("SM9 unwrap: %v", err)
	}
	wrappedKey := requireDecoded(t, requireString(t, wrapped, "key"), "SM9 wrapped key")
	unwrappedKey := requireDecoded(t, requireString(t, unwrapped, "key"), "SM9 unwrapped key")
	if !bytes.Equal(wrappedKey, unwrappedKey) {
		t.Fatal("SM9 wrapped and unwrapped keys differ")
	}

	agreementMaster, err := handle(request{Command: "sm9GenerateMaster", Purpose: "agreement"})
	if err != nil {
		t.Fatalf("generate SM9 agreement master: %v", err)
	}
	initiatorID := encoded([]byte("initiator@example.test"))
	responderID := encoded([]byte("responder@example.test"))
	initiator, err := handle(request{
		Command:       "sm9GenerateUser",
		Purpose:       "agreement",
		MasterPrivate: requireString(t, agreementMaster, "privateKey"),
		Identity:      initiatorID,
	})
	if err != nil {
		t.Fatalf("generate SM9 agreement initiator: %v", err)
	}
	responder, err := handle(request{
		Command:       "sm9GenerateUser",
		Purpose:       "agreement",
		MasterPrivate: requireString(t, agreementMaster, "privateKey"),
		Identity:      responderID,
	})
	if err != nil {
		t.Fatalf("generate SM9 agreement responder: %v", err)
	}
	agreement, err := handle(request{
		Command:         "sm9Agreement",
		UserPrivate:     requireString(t, initiator, "userPrivate"),
		PeerUserPrivate: requireString(t, responder, "userPrivate"),
		Identity:        initiatorID,
		PeerIdentity:    responderID,
		Length:          32,
	})
	if err != nil {
		t.Fatalf("SM9 agreement: %v", err)
	}
	if !requireBool(t, agreement, "confirmed") {
		t.Fatal("SM9 agreement did not confirm both parties")
	}
	if got := requireDecoded(t, requireString(t, agreement, "key"), "SM9 agreement key"); len(got) != 32 {
		t.Fatalf("unexpected SM9 agreement key length: %d", len(got))
	}
}

func TestSM2AgreementAndBounds(t *testing.T) {
	initiatorPrivate := make([]byte, 32)
	responderPrivate := make([]byte, 32)
	initiatorPrivate[31] = 1
	responderPrivate[31] = 2

	req := request{
		Command:         "sm2Agreement",
		UserPrivate:     encoded(initiatorPrivate),
		PeerUserPrivate: encoded(responderPrivate),
		Identity:        encoded([]byte("1234567812345678")),
		PeerIdentity:    encoded([]byte("8765432187654321")),
		Length:          32,
	}
	result, err := handle(req)
	if err != nil {
		t.Fatalf("SM2 agreement: %v", err)
	}
	if !requireBool(t, result, "confirmed") {
		t.Fatal("SM2 agreement did not confirm both parties")
	}
	if got := requireDecoded(t, requireString(t, result, "key"), "SM2 agreement key"); len(got) != 32 {
		t.Fatalf("unexpected SM2 agreement key length: %d", len(got))
	}

	req.Length = 0
	if _, err := handle(req); err == nil {
		t.Fatal("SM2 agreement must reject a zero output length")
	}
}

func testRSACertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PKCS7 command test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create RSA certificate: %v", err)
	}
	return certificateDER, x509.MarshalPKCS1PrivateKey(privateKey)
}

func TestPKCS7AttachedDetachedAndTamper(t *testing.T) {
	certificateDER, privateDER := testRSACertificate(t)
	content := []byte("PKCS7 signed content")

	attached, err := handle(request{
		Command:     "pkcs7Sign",
		Input:       encoded(content),
		Certificate: encoded(certificateDER),
		PrivateKey:  encoded(privateDER),
	})
	if err != nil {
		t.Fatalf("PKCS7 attached sign: %v", err)
	}
	attachedVerified, err := handle(request{
		Command:   "pkcs7Verify",
		Signature: requireString(t, attached, "signature"),
	})
	if err != nil {
		t.Fatalf("PKCS7 attached verify: %v", err)
	}
	if !requireBool(t, attachedVerified, "verified") {
		t.Fatal("valid PKCS7 attached signature was rejected")
	}
	if got := requireDecoded(t, requireString(t, attachedVerified, "content"), "PKCS7 attached content"); !bytes.Equal(got, content) {
		t.Fatalf("PKCS7 attached content mismatch: %q", got)
	}

	detached, err := handle(request{
		Command:     "pkcs7Sign",
		Input:       encoded(content),
		Certificate: encoded(certificateDER),
		PrivateKey:  encoded(privateDER),
		Detached:    true,
	})
	if err != nil {
		t.Fatalf("PKCS7 detached sign: %v", err)
	}
	detachedSignature := requireString(t, detached, "signature")
	validDetached, err := handle(request{
		Command:   "pkcs7Verify",
		Input:     encoded(content),
		Signature: detachedSignature,
		Detached:  true,
	})
	if err != nil {
		t.Fatalf("PKCS7 detached verify: %v", err)
	}
	if !requireBool(t, validDetached, "verified") {
		t.Fatal("valid PKCS7 detached signature was rejected")
	}

	tampered, err := handle(request{
		Command:   "pkcs7Verify",
		Input:     encoded([]byte("tampered PKCS7 content")),
		Signature: detachedSignature,
		Detached:  true,
	})
	if err != nil {
		t.Fatalf("PKCS7 tamper check should return a verification result: %v", err)
	}
	if requireBool(t, tampered, "verified") {
		t.Fatal("PKCS7 accepted tampered detached content")
	}
}

func TestSelfTestContract(t *testing.T) {
	data, err := handle(request{Command: "selfTest"})
	if err != nil {
		t.Fatalf("selfTest: %v", err)
	}
	if requireString(t, data, "engine") != "gmsm" {
		t.Fatalf("unexpected engine: %#v", data["engine"])
	}
	if requireString(t, data, "version") != "v0.43.0" {
		t.Fatalf("unexpected engine version: %#v", data["version"])
	}
	if !requireBool(t, data, "zuc") || !requireBool(t, data, "sm9") {
		t.Fatalf("selfTest did not confirm required algorithms: %#v", data)
	}
}
