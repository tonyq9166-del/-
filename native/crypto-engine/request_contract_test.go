package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

// This suite uses the actual request reader and actual native dispatcher. The
// RSA certificate is generated per run and is never stored in product assets.
func invokeInputContract(t *testing.T, fields map[string]any) (map[string]any, error) {
	t.Helper()
	wire, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	req, err := readNativeRequest(bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	return handle(req)
}

func TestNativeRequestReaderPresenceAndRejections(t *testing.T) {
	for _, wire := range []string{`{"command":"pkcs7Sign","input":""}`, `{"command":"pkcs7Sign","messageConfirmed":true}`} {
		req, err := readNativeRequest(strings.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		b, err := messageBytes(req, "message")
		if err != nil || b == nil || len(b) != 0 {
			t.Fatalf("explicit empty lost: %q %v", wire, err)
		}
	}
	req, err := readNativeRequest(strings.NewReader(`{"command":"pkcs7Sign"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = messageBytes(req, "message"); err == nil {
		t.Fatal("missing became empty")
	}
	for _, wire := range []string{`null`, `{"command":"selfTest","command":"sm9Sign"}`, `{"command":"selfTest","Command":"selfTest"}`, `{"command":"selfTest","input":null}`, `{"command":"selfTest","unknown":1}`, `{"command":"selfTest"}{"command":"selfTest"}`, `{"command":"selfTest","messageConfirmed":"true"}`} {
		if _, err := readNativeRequest(strings.NewReader(wire)); err == nil {
			t.Fatalf("accepted %s", wire)
		}
	}
	for _, command := range []string{"sm9GenerateMaster", "sm9GenerateUser"} {
		data, err := handle(request{Command: command, Purpose: "sing"})
		if err == nil || data != nil || !strings.Contains(err.Error(), "用途") {
			t.Fatalf("wrong purpose: %v %v", data, err)
		}
	}
}

func TestCMSCommandEmptyAndWhitespaceMessages(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(73), Subject: pkix.Name{CommonName: "request-contract.local"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, detached := range []bool{false, true} {
		for i, message := range [][]byte{[]byte{}, []byte(" "), []byte("\n"), []byte("\r\n"), {0}, {0xef, 0xbb, 0xbf, 0x41}} {
			signed, err := invokeInputContract(t, map[string]any{"command": "pkcs7Sign", "input": encoded(message), "certificate": encoded(cert), "privateKey": encoded(private), "detached": detached})
			if err != nil {
				t.Fatalf("sign detached=%v message=%d: %v", detached, i, err)
			}
			signature := requireString(t, signed, "signature")
			verify := map[string]any{"command": "pkcs7Verify", "signature": signature, "detached": detached}
			if detached {
				verify["input"] = encoded(message)
			}
			actual, err := invokeInputContract(t, verify)
			if err != nil || actual["verified"] != true {
				t.Fatalf("verify: %v %v", actual, err)
			}
			content, ok := actual["content"].(string)
			if !ok || content != encoded(message) {
				t.Fatalf("message changed: %v", actual)
			}
			if detached {
				verify["input"] = encoded(append(bytes.Clone(message), 0x42))
				actual, err = invokeInputContract(t, verify)
				if err == nil && actual["verified"] == true {
					t.Fatal("accepted altered message")
				}
				delete(verify, "input")
				actual, err = invokeInputContract(t, verify)
				if err == nil || actual != nil {
					t.Fatal("missing detached content accepted")
				}
			}
		}
	}
	for _, input := range []any{nil, "AB==", "AA==\n"} {
		actual, err := invokeInputContract(t, map[string]any{"command": "pkcs7Sign", "input": input, "certificate": encoded(cert), "privateKey": encoded(private)})
		if err == nil || actual != nil {
			t.Fatal("invalid message accepted")
		}
	}
	// Empty data does not relax required key/certificate fields.
	actual, err := invokeInputContract(t, map[string]any{"command": "pkcs7Sign", "input": "", "certificate": "", "privateKey": ""})
	if err == nil || actual != nil {
		t.Fatal("missing signing materials accepted")
	}
}

func TestSM9CommandEmptySignatureAndTampering(t *testing.T) {
	master, err := handle(request{Command: "sm9GenerateMaster", Purpose: "sign"})
	if err != nil {
		t.Fatal(err)
	}
	id := encoded([]byte("empty-message@example.test"))
	user, err := handle(request{Command: "sm9GenerateUser", Purpose: "sign", MasterPrivate: requireString(t, master, "privateKey"), Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range []string{"", "IA==", "Cg==", "AA=="} {
		signed, err := invokeInputContract(t, map[string]any{"command": "sm9Sign", "userPrivate": requireString(t, user, "userPrivate"), "input": message})
		if err != nil {
			t.Fatal(err)
		}
		verify := map[string]any{"command": "sm9Verify", "masterPublic": requireString(t, master, "publicKey"), "identity": id, "input": message, "signature": requireString(t, signed, "signature")}
		result, err := invokeInputContract(t, verify)
		if err != nil || result["verified"] != true {
			t.Fatalf("verify empty/whitespace: %v %v", result, err)
		}
		m, _ := base64.StdEncoding.DecodeString(message)
		verify["input"] = encoded(append(m, 0x42))
		result, err = invokeInputContract(t, verify)
		if err == nil && result["verified"] == true {
			t.Fatal("accepted different message")
		}
		delete(verify, "input")
		result, err = invokeInputContract(t, verify)
		if err == nil || result != nil {
			t.Fatal("missing raw signature message accepted")
		}
	}
}

func TestZUCExplicitEmptyAndMissing(t *testing.T) {
	for _, command := range []string{"zucCrypt", "zucMac"} {
		fields := map[string]any{"command": command, "key": encoded(make([]byte, 16)), "iv": encoded(make([]byte, 16)), "input": ""}
		result, err := invokeInputContract(t, fields)
		if err != nil {
			t.Fatal(err)
		}
		output, ok := result["output"].(string)
		if !ok {
			t.Fatal("missing output")
		}
		if command == "zucCrypt" && output != "" {
			t.Fatal("empty crypt produced data")
		}
		if command == "zucMac" {
			b, err := base64.StdEncoding.DecodeString(output)
			if err != nil || len(b) != 4 {
				t.Fatal("empty MAC missing")
			}
		}
		delete(fields, "input")
		result, err = invokeInputContract(t, fields)
		if err == nil || result != nil {
			t.Fatal("missing input accepted")
		}
	}
}
