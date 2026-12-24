package main

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func TestDatagramAgreementIndependentPython(t *testing.T) {
	var f struct {
		Vectors []struct{ ServerStatic, ServerEphemeral, ClientStatic, ClientEphemeral, ServerPoint, ClientPoint, ServerIdentity, ClientIdentity, Expected string }
	}
	data, e := os.ReadFile("../../scripts/fixtures/sm2-capture-reference-20261024.json")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(data, &f); e != nil {
		t.Fatal(e)
	}
	unhex := func(s string) []byte {
		v, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	cert := func(s string) (string, string) {
		key, e := sm2.NewPrivateKey(unhex(s))
		if e != nil {
			t.Fatal(e)
		}
		template := &smx509.Certificate{SerialNumber: big.NewInt(44), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY SM2 capture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyAgreement}
		der, e := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		priv, e := smx509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return encoded(der), encoded(priv)
	}
	for index, v := range f.Vectors {
		server, serverKey := cert(v.ServerStatic)
		client, clientKey := cert(v.ClientStatic)
		a := request{Command: "datagramAgreement", Purpose: "dtlcp-agreement", ParameterSet: "SM2", Context: "server", Length: 48, PrivateKey: serverKey, Certificate: server, PeerCertificate: client, Key: encoded(unhex(v.ServerEphemeral)), Input: encoded(unhex(v.ServerPoint)), PublicKey: encoded(unhex(v.ClientPoint)), Identity: encoded(unhex(v.ServerIdentity)), PeerIdentity: encoded(unhex(v.ClientIdentity)), LearningTrace: true}
		if exportPath := os.Getenv("SM2_CAPTURE_FIXTURE_PATH"); exportPath != "" && index == 0 {
			blob, err := json.MarshalIndent(map[string]any{"request": a, "expectedOutput": encoded(unhex(v.Expected)), "serverPrivateScalar": v.ServerStatic, "clientPrivateScalar": v.ClientStatic, "serverEphemeral": v.ServerEphemeral, "clientEphemeral": v.ClientEphemeral, "serverPoint": v.ServerPoint, "clientPoint": v.ClientPoint, "clientCertificate": client, "clientPrivateKey": clientKey}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(exportPath, blob, 0600); err != nil {
				t.Fatal(err)
			}
		}
		b := a
		b.Context = "client"
		b.PrivateKey = clientKey
		b.Certificate = client
		b.PeerCertificate = server
		b.Key = encoded(unhex(v.ClientEphemeral))
		b.Input = encoded(unhex(v.ClientPoint))
		b.PublicKey = encoded(unhex(v.ServerPoint))
		b.Identity = a.PeerIdentity
		b.PeerIdentity = a.Identity
		for _, req := range []request{a, b} {
			count := 0
			req.observer = func(observer.Step) { count++ }
			out, e := handleDatagramAgreement(req)
			if e != nil {
				t.Fatal(e)
			}
			if out["output"] != encoded(unhex(v.Expected)) || out["trustChecked"] != false || out["sessionAuthenticated"] != false || out["ephemeralMatched"] != true || count != 0 {
				t.Fatal("independent expected PMS / trust / unpublished observer mismatch", out)
			}
		}
		cases := []func(*request){func(r *request) { r.Context = "" }, func(r *request) { r.Length = 32 }, func(r *request) { r.Purpose = "tls-agreement" }, func(r *request) { r.ParameterSet = "ECDH" }, func(r *request) { r.PrivateKey = clientKey }, func(r *request) { r.Input = b.Input }, func(r *request) { r.Key = encoded(make([]byte, 32)) }, func(r *request) { r.PublicKey = encoded(make([]byte, 65)) }, func(r *request) { r.Certificate = "AA==" }, func(r *request) { r.PeerCertificate = "AA==" }}
		for _, mutate := range cases {
			bad := a
			mutate(&bad)
			if result, e := handleDatagramAgreement(bad); e == nil || result != nil {
				t.Fatal("invalid material must fail without candidate", result, e)
			}
		}
	}
}

func TestCapturedCertificateExplicitZeroUsage(t *testing.T) {
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := smx509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, explicit := range []bool{false, true} {
		template := &smx509.Certificate{SerialNumber: big.NewInt(71), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY key usage boundary"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		if explicit {
			template.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 15}, Critical: true, Value: []byte{3, 1, 0}}}
		}
		der, e := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := smx509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		for _, usage := range []x509.KeyUsage{x509.KeyUsageKeyAgreement, x509.KeyUsageKeyEncipherment} {
			if capturedCertificateAllows(parsed, usage) == explicit {
				t.Fatal("absent and explicit zero KeyUsage must be distinguished")
			}
		}
		if !explicit {
			continue
		}
		for _, req := range []request{
			{Command: "datagramAgreement", ParameterSet: "SM2", Purpose: "dtlcp-agreement", Context: "server", Length: 48, PrivateKey: encoded(private), Certificate: encoded(der)},
			{Command: "datagramPremasterDecrypt", ParameterSet: "SM2", Purpose: "dtlcp-premaster", Context: "0101", PrivateKey: encoded(private), Certificate: encoded(der), Ciphertext: encoded(make([]byte, 145))},
		} {
			var result map[string]any
			if req.Command == "datagramAgreement" {
				result, e = handleDatagramAgreement(req)
			} else {
				result, e = handleDatagramPremaster(req)
			}
			if e == nil || result != nil || !strings.Contains(e.Error(), "用途") {
				t.Fatal("explicit zero usage must reject at material boundary without candidate", result, e)
			}
		}
	}
}
