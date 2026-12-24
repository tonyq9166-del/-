package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func TestDatagramPremasterOpenSSL(t *testing.T) {
	openssl := os.Getenv("OPENSSL_EXE")
	if openssl == "" {
		openssl = `C:\Program Files\Git\usr\bin\openssl.exe`
	}
	if _, err := os.Stat(openssl); err != nil {
		t.Fatal("Independent OpenSSL required:", err)
	}
	for _, algorithm := range []string{"RSA", "SM2"} {
		t.Run(algorithm, func(t *testing.T) {
			dir := t.TempDir()
			var key any
			if algorithm == "RSA" {
				k, e := rsa.GenerateKey(rand.Reader, 2048)
				if e != nil {
					t.Fatal(e)
				}
				key = k
			} else {
				k, e := sm2.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				key = k
			}
			var public any
			if k, ok := key.(*rsa.PrivateKey); ok {
				public = &k.PublicKey
			} else {
				public = &key.(*sm2.PrivateKey).PublicKey
			}
			template := &smx509.Certificate{SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY captured PMS"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment}
			cert, e := smx509.CreateCertificate(rand.Reader, template, template, public, key)
			if e != nil {
				t.Fatal(e)
			}
			der, e := smx509.MarshalPKCS8PrivateKey(key)
			if e != nil {
				t.Fatal(e)
			}
			pub, e := smx509.MarshalPKIXPublicKey(public)
			if e != nil {
				t.Fatal(e)
			}
			pubPath := filepath.Join(dir, "pub.pem")
			os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0600)
			version := []byte{0xfe, 0xfd}
			purpose := "dtls-premaster"
			context := "fefd"
			if algorithm == "SM2" {
				version = []byte{1, 1}
				purpose = "dtlcp-premaster"
				context = "0101"
			}
			plain := append(version, bytes.Repeat([]byte{0x37}, 46)...)
			encrypt := func(input []byte) []byte {
				t.Helper()
				p := filepath.Join(dir, "input.bin")
				os.WriteFile(p, input, 0600)
				args := []string{"pkeyutl", "-encrypt", "-pubin", "-inkey", pubPath, "-in", p}
				if algorithm == "RSA" {
					args = append(args, "-pkeyopt", "rsa_padding_mode:pkcs1")
				}
				out, e := exec.Command(openssl, args...).CombinedOutput()
				if e != nil {
					t.Fatal("OpenSSL encryption:", e, string(out))
				}
				return out
			}
			ct := encrypt(plain)
			count := 0
			req := request{ParameterSet: algorithm, Purpose: purpose, Context: context, Certificate: encoded(cert), PrivateKey: encoded(der), Ciphertext: encoded(ct), LearningTrace: true, observer: func(observer.Step) { count++ }}
			out, e := handleDatagramPremaster(req)
			if e != nil {
				t.Fatal(e)
			}
			if out["output"] != encoded(plain) || out["certificateMatched"] != true || out["trustChecked"] != false || out["sessionAuthenticated"] != false || count != 0 {
				t.Fatal("actual OpenSSL PMS mismatch or leaked trace")
			}
			if algorithm == "RSA" {
				req.PrivateKey = encoded(x509.MarshalPKCS1PrivateKey(key.(*rsa.PrivateKey)))
				if _, e = handleDatagramPremaster(req); e != nil {
					t.Fatal("PKCS1 key", e)
				}
			}
			mutations := []func(*request){func(r *request) { r.Context = "0000" }, func(r *request) { r.Purpose = "unknown" }, func(r *request) { r.ParameterSet = "ECDHE" }, func(r *request) { r.Ciphertext = encoded([]byte{1}) }, func(r *request) { r.Certificate = encoded([]byte{1}) }, func(r *request) { r.PrivateKey = encoded([]byte{1}) }, func(r *request) { bad := append([]byte{}, ct...); bad[len(bad)-1] ^= 1; r.Ciphertext = encoded(bad) }, func(r *request) { r.Ciphertext = encoded(encrypt(append([]byte{0, 0}, plain[2:]...))) }, func(r *request) { r.Ciphertext = encoded(encrypt(plain[:47])) }, func(r *request) { r.Ciphertext = encoded(encrypt(append(append([]byte{}, plain...), 0))) }}
			for i, mutate := range mutations {
				bad := req
				mutate(&bad)
				out, e := handleDatagramPremaster(bad)
				if e == nil || out != nil || count != 0 {
					t.Fatalf("negative %d returned candidate/trace: %v", i, e)
				}
			}
			if algorithm == "SM2" {
				raw, e := sm2.ASN1Ciphertext2Plain(ct, sm2.NewPlainEncrypterOpts(sm2.MarshalUncompressed, sm2.C1C3C2))
				if e != nil {
					t.Fatal(e)
				}
				req.Ciphertext = encoded(raw)
				if out, e = handleDatagramPremaster(req); e != nil || out["output"] != encoded(plain) {
					t.Fatal("standard raw C1C3C2", e)
				}
			}
		})
	}
}

func TestDatagramPremasterWrongCertificateAndVersion(t *testing.T) {
	a, b := cmsPDFTestIdentity(t), cmsPDFTestIdentity(t)
	plain := append([]byte{0xfe, 0xff}, bytes.Repeat([]byte{3}, 46)...)
	ct, e := rsa.EncryptPKCS1v15(rand.Reader, &a.key.PublicKey, plain)
	if e != nil {
		t.Fatal(e)
	}
	r := request{ParameterSet: "RSA", Purpose: "dtls-premaster", Context: "feff", Certificate: encoded(a.certDER), PrivateKey: encoded(a.keyDER), Ciphertext: encoded(ct)}
	if _, e = handleDatagramPremaster(r); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*request){func(x *request) { x.Certificate = encoded(b.certDER) }, func(x *request) { x.PrivateKey = encoded(b.keyDER) }, func(x *request) { x.Context = "fefd" }, func(x *request) { x.Context = "FEFF" }, func(x *request) { x.Context = "feff00" }} {
		bad := r
		mutate(&bad)
		if result, e := handleDatagramPremaster(bad); e == nil || result != nil {
			t.Fatal("mismatch accepted")
		}
	}
}
