package main

// Optional explicit independent reference; never silently skip when requested.
// No executable is built. Every native operation occurs in this Go test process.
import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/emmansun/gmsm/mldsa"
	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/slhdsa"
	"github.com/emmansun/gmsm/smx509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPQCIndependentOpenSSLAllParameters(t *testing.T) {
	openssl := os.Getenv("PQC_OPENSSL_INTEROP_BIN")
	if openssl == "" {
		t.Skip("set PQC_OPENSSL_INTEROP_BIN explicitly for independent all-parameter interoperability")
	}
	output := os.Getenv("PQC_OPENSSL_INTEROP_OUTPUT")
	if output == "" {
		t.Fatal("PQC_OPENSSL_INTEROP_OUTPUT must name an explicit TEST_ONLY evidence directory")
	}
	if err := os.MkdirAll(output, 0700); err != nil {
		t.Fatal(err)
	}
	report := struct {
		Passed  bool             `json:"passed"`
		Scope   string           `json:"scope"`
		OpenSSL string           `json:"openssl"`
		Checks  []map[string]any `json:"checks"`
	}{Scope: "Independent OpenSSL pure ML-DSA/SLH-DSA all 15 parameter sets; native library in Go test process, empty and full originals, context/signature negatives. Not certificate trust or installed-client acceptance."}
	run := func(args ...string) []byte {
		cmd := exec.Command(openssl, args...)
		cmd.Dir = output
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("OpenSSL %s failed: %v\n%s", strings.Join(args, " "), err, b)
		}
		return b
	}
	report.OpenSSL = strings.TrimSpace(string(run("version")))
	writeReport := func() {
		b, _ := json.MarshalIndent(report, "", "  ")
		if err := os.WriteFile(filepath.Join(output, "report.json"), b, 0600); err != nil {
			t.Error(err)
		}
	}
	defer writeReport()
	algorithms := []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	for _, family := range []string{"SHA2", "SHAKE"} {
		for _, set := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
			algorithms = append(algorithms, "SLH-DSA-"+family+"-"+set)
		}
	}
	for _, algorithm := range algorithms {
		ok := t.Run(algorithm, func(t *testing.T) {
			run := func(args ...string) []byte {
				cmd := exec.Command(openssl, args...)
				cmd.Dir = output
				b, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("OpenSSL %s failed: %v\n%s", strings.Join(args, " "), err, b)
				}
				return b
			}
			steps := 0
			req := request{ParameterSet: algorithm, observer: func(observer.Step) { steps++ }}
			key, err := generatePQCSigner(req)
			if err != nil {
				t.Fatal(err)
			}
			private, err := smx509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			public, err := smx509.MarshalPKIXPublicKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			prefix := strings.ReplaceAll(algorithm, "-", "_")
			file := func(suffix string) string { return filepath.Join(output, prefix+suffix) }
			write := func(name string, b []byte) {
				if err := os.WriteFile(name, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(file(".native.key.der"), private)
			write(file(".native.pub.der"), public)
			run("genpkey", "-algorithm", algorithm, "-outform", "DER", "-out", file(".openssl.key.der"))
			run("pkey", "-in", file(".openssl.key.der"), "-inform", "DER", "-pubout", "-outform", "DER", "-out", file(".openssl.pub.der"))
			sslPublicDER, err := os.ReadFile(file(".openssl.pub.der"))
			if err != nil {
				t.Fatal(err)
			}
			sslPublic, err := smx509.ParsePKIXPublicKey(sslPublicDER)
			if err != nil {
				t.Fatal(err)
			}
			for index, message := range [][]byte{{}, []byte("TEST_ONLY full original, no prehash\x00\xff")} {
				label := []string{"empty", "full"}[index]
				messageFile := file("." + label + ".bin")
				write(messageFile, message)
				context := []byte("TEST_ONLY context")
				var opts crypto.SignerOpts = &mldsa.Options{Context: context}
				if strings.HasPrefix(algorithm, "SLH-") {
					opts = &slhdsa.Options{Context: context}
				}
				signature, err := key.Sign(rand.Reader, message, opts)
				if err != nil {
					t.Fatal(err)
				}
				signatureFile := file("." + label + ".native.sig")
				write(signatureFile, signature)
				// pkeyutl 3.5.6 refuses its zero-byte oneshot allocation. dgst's
				// streaming EVP path accepts the actual empty original; no hash
				// algorithm or substitute byte is passed to these pure schemes.
				run("dgst", "-verify", file(".native.pub.der"), "-keyform", "DER", "-signature", signatureFile, "-sigopt", "context-string:TEST_ONLY context", messageFile)
				sslSigFile := file("." + label + ".openssl.sig")
				run("dgst", "-sign", file(".openssl.key.der"), "-keyform", "DER", "-out", sslSigFile, "-sigopt", "context-string:TEST_ONLY context", messageFile)
				sslSignature, err := os.ReadFile(sslSigFile)
				if err != nil {
					t.Fatal(err)
				}
				if !verifyPQCMessage(sslPublic, message, sslSignature, context) {
					t.Fatal("OpenSSL signature failed native verification")
				}
				if verifyPQCMessage(sslPublic, message, sslSignature, []byte("wrong")) {
					t.Fatal("wrong ctx native verified")
				}
				bad := append([]byte{}, sslSignature...)
				bad[0] ^= 1
				if verifyPQCMessage(sslPublic, message, bad, context) {
					t.Fatal("flipped signature native verified")
				}
				for _, negative := range []string{"context", "signature"} {
					args := []string{"dgst", "-verify", file(".native.pub.der"), "-keyform", "DER", "-signature", signatureFile, "-sigopt", "context-string:wrong", messageFile}
					if negative == "signature" {
						bad := append([]byte{}, signature...)
						bad[0] ^= 1
						badFile := file("." + label + ".flipped.sig")
						write(badFile, bad)
						args = []string{"dgst", "-verify", file(".native.pub.der"), "-keyform", "DER", "-signature", badFile, "-sigopt", "context-string:TEST_ONLY context", messageFile}
					}
					if b, err := exec.Command(openssl, args...).CombinedOutput(); err == nil {
						t.Fatalf("OpenSSL %s negative verified: %s", negative, b)
					}
				}
				sum := sha256.Sum256(message)
				report.Checks = append(report.Checks, map[string]any{"algorithm": algorithm, "message": label, "messageBytes": len(message), "messageSha256": hex.EncodeToString(sum[:]), "nativeToOpenSSL": true, "openSSLToNative": true, "nativeWrongContext": false, "nativeFlippedSignature": false, "openSSLWrongContext": false, "openSSLFlippedSignature": false, "actualObservedStepsSoFar": steps})
				writeReport()
			}
		})
		if !ok {
			return
		}
	}
	report.Passed = true
}
