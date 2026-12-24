package requestwire

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The independent OpenSSL process generates and mathematically verifies CMS.
// Actual production code under test is the content-selection / request boundary,
// NOT the application's gmsm CMS parser or trust/revocation implementation.
func cmsTool(t *testing.T, dir string, args ...string) ([]byte, error) {
	t.Helper()
	exe := os.Getenv("OPENSSL")
	if exe == "" {
		exe = "openssl"
	}
	c := exec.Command(exe, args...)
	c.Dir = dir
	return c.CombinedOutput()
}
func cmsMust(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := cmsTool(t, dir, args...); err != nil {
		t.Fatalf("openssl %v: %v: %s", args, err, out)
	}
}
func children(t *testing.T, v asn1.RawValue) []asn1.RawValue {
	t.Helper()
	rest := v.Bytes
	out := []asn1.RawValue{}
	for len(rest) > 0 {
		var child asn1.RawValue
		next, err := asn1.Unmarshal(rest, &child)
		if err != nil || len(next) >= len(rest) {
			t.Fatalf("test CMS traversal: %v", err)
		}
		out = append(out, child)
		rest = next
	}
	return out
}
func embeddedCms(t *testing.T, data []byte) []byte {
	t.Helper()
	var root asn1.RawValue
	rest, err := asn1.Unmarshal(data, &root)
	if err != nil || len(rest) != 0 || root.Tag != 16 {
		t.Fatalf("test CMS root: %v", err)
	}
	outer := children(t, root)
	if len(outer) != 2 || outer[1].Class != 2 || outer[1].Tag != 0 {
		t.Fatal("test ContentInfo structure")
	}
	signed := children(t, outer[1])
	if len(signed) != 1 {
		t.Fatal("test SignedData wrapper")
	}
	fields := children(t, signed[0])
	if len(fields) < 4 {
		t.Fatal("test SignedData fields")
	}
	content := children(t, fields[2])
	if len(content) == 1 {
		return nil
	}
	if len(content) != 2 || content[1].Class != 2 || content[1].Tag != 0 {
		t.Fatal("test content wrapper")
	}
	octet := children(t, content[1])
	if len(octet) != 1 || octet[0].Class != 0 || octet[0].Tag != 4 || octet[0].IsCompound {
		t.Fatal("test expects definite primitive OCTET STRING")
	}
	out := make([]byte, len(octet[0].Bytes))
	copy(out, octet[0].Bytes)
	return out
}
func TestBatchECMSActualSignedContentSelection(t *testing.T) {
	// Keep a CLI prerequisite out of the ordinary cross-platform Go unit suite.
	// This opt-in suite fails (never skips) for missing tools once enabled.
	if os.Getenv("OCT_RUN_BATCH_E_CMS_INTEROP") != "1" {
		t.Skip("set OCT_RUN_BATCH_E_CMS_INTEROP=1 to run actual OpenSSL 3.5+ CMS interoperability cases")
	}
	for _, alg := range []string{"EC", "RSA", "ML-DSA-44", "ML-DSA-65", "SLH-DSA-SHA2-128f"} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"req", "-x509", "-newkey", alg, "-noenc", "-keyout", "key.pem", "-out", "cert.pem", "-days", "1", "-subj", "/CN=batch-e-test", "-addext", "basicConstraints=critical,CA:FALSE"}
			if alg == "EC" {
				args = append(args, "-pkeyopt", "ec_paramgen_curve:P-256")
			}
			if alg == "RSA" {
				args[3] = "rsa:2048"
			}
			cmsMust(t, dir, args...)
			inputs := [][]byte{make([]byte, 0), []byte("\xef\xbb\xbf中文😀\x00\r\n"), make([]byte, 256)}
			for i := range inputs[2] {
				inputs[2][i] = byte(i)
			}
			for i, input := range inputs {
				for _, detached := range []bool{false, true} {
					t.Run(string(rune('a'+i))+map[bool]string{false: "-attached", true: "-detached"}[detached], func(t *testing.T) {
						if err := os.WriteFile(filepath.Join(dir, "input.bin"), input, 0600); err != nil {
							t.Fatal(err)
						}
						signArgs := []string{"cms", "-sign", "-binary", "-in", "input.bin", "-signer", "cert.pem", "-inkey", "key.pem", "-outform", "DER", "-out", "signed.der", "-nosmimecap", "-md", "sha512"}
						if !detached {
							signArgs = append(signArgs, "-nodetach")
						}
						cmsMust(t, dir, signArgs...)
						data, err := os.ReadFile(filepath.Join(dir, "signed.der"))
						if err != nil {
							t.Fatal(err)
						}
						embedded := embeddedCms(t, data)
						if detached {
							if embedded != nil {
								t.Fatal("external CMS unexpectedly embedded content")
							}
						} else if embedded == nil || !bytes.Equal(embedded, input) {
							t.Fatal("attached content bytes/presence differ")
						}
						external := base64.StdEncoding.EncodeToString(input)
						if err := ValidateContentSelection(embedded, detached, external, true); err != nil {
							t.Fatal(err)
						}
						verifyArgs := []string{"cms", "-verify", "-binary", "-inform", "DER", "-in", "signed.der", "-noverify", "-out", "restored.bin"}
						if detached {
							verifyArgs = append(verifyArgs, "-content", "input.bin")
						}
						cmsMust(t, dir, verifyArgs...)
						restored, err := os.ReadFile(filepath.Join(dir, "restored.bin"))
						if err != nil || !bytes.Equal(restored, input) {
							t.Fatal("actual signature-verified content differs", err)
						}
						if err := ValidateContentSelection(embedded, true, external, true); err != nil {
							t.Fatal("same external bytes refused", err)
						}
						if err := ValidateContentSelection(embedded, true, "", false); err == nil {
							t.Fatal("absent external source was silently assumed empty")
						}
						changed := append(append([]byte(nil), input...), 1)
						if detached {
							if err := ValidateContentSelection(nil, true, base64.StdEncoding.EncodeToString(changed), true); err != nil {
								t.Fatal("boundary should not claim to check the signature")
							}
							if err := os.WriteFile(filepath.Join(dir, "input.bin"), changed, 0600); err != nil {
								t.Fatal(err)
							}
							if _, err := cmsTool(t, dir, verifyArgs...); err == nil {
								t.Fatal("actual CMS signature accepted changed detached message")
							}
							if err := ValidateContentSelection(nil, false, "", false); err == nil {
								t.Fatal("absent embedded source passed as Attach")
							}
						} else if err := ValidateContentSelection(embedded, true, base64.StdEncoding.EncodeToString(changed), true); err == nil {
							t.Fatal("external source overwrote signed embedded content")
						}
					})
				}
			}
		})
	}
}
