package main

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func pqcParamDER(t *testing.T, v any) []byte {
	t.Helper()
	b, e := asn1.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func pqcParamFields(t *testing.T, b []byte) []asn1.RawValue {
	t.Helper()
	var root asn1.RawValue
	r, e := asn1.Unmarshal(b, &root)
	if e != nil || len(r) != 0 || !root.IsCompound {
		t.Fatalf("invalid container %v", e)
	}
	var out []asn1.RawValue
	for len(root.Bytes) > 0 {
		var v asn1.RawValue
		r, e = asn1.Unmarshal(root.Bytes, &v)
		if e != nil {
			t.Fatal(e)
		}
		out = append(out, v)
		root.Bytes = r
	}
	return out
}
func pqcParamPack(t *testing.T, tag int, parts []asn1.RawValue) []byte {
	t.Helper()
	var body []byte
	for _, p := range parts {
		body = append(body, p.FullBytes...)
	}
	return pqcParamDER(t, asn1.RawValue{Tag: tag, IsCompound: true, Bytes: body})
}
func pqcParamAI(t *testing.T, b []byte) pkix.AlgorithmIdentifier {
	t.Helper()
	var a pkix.AlgorithmIdentifier
	r, e := asn1.Unmarshal(b, &a)
	if e != nil || len(r) != 0 {
		t.Fatal("bad AI fixture", e)
	}
	return a
}
func pqcParamCommand(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "openssl", args...)
	b, e := c.CombinedOutput()
	if e != nil {
		t.Fatalf("openssl %v: %v %s", args, e, b)
	}
	return b
}
func TestPQCCMSParameterInventory(t *testing.T) {
	for n := 17; n <= 31; n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			a := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, n}}
			if e := pqcCMSAbsentParameters(a, a); e != nil {
				t.Fatal(e)
			}
			for _, p := range []asn1.RawValue{{FullBytes: []byte{5, 0}}, {Tag: 5}, {FullBytes: []byte{48, 0}}, {Tag: 4, Bytes: []byte{1}}, {Class: 2, Tag: 0, IsCompound: true}, {FullBytes: []byte{0, 0}}} {
				b := a
				b.Parameters = p
				if e := pqcCMSAbsentParameters(a, b); e == nil {
					t.Fatal("signature parameters ignored")
				}
				if e := pqcCMSAbsentParameters(b, a); e == nil {
					t.Fatal("public-key parameters ignored")
				}
			}
		})
	}
}
func TestPQCCMSNativeSignedMaterial(t *testing.T) {
	if os.Getenv("PQC_OPENSSL_INTEROP") != "1" {
		t.Skip("set PQC_OPENSSL_INTEROP=1 to run independent OpenSSL 3.5+ ML-DSA/SLH-DSA CMS fixtures")
	}
	// Real OpenSSL ML-DSA/SLH-DSA CMS is the independent material producer and
	// signature oracle. This runs the production profile helper, not the pinned
	// gmsm CMS verifier or a certificate trust/path evaluation.
	for _, v := range []struct{ algorithm, hash string }{{"ML-DSA-44", "sha256"}, {"ML-DSA-65", "sha384"}, {"ML-DSA-87", "sha512"}, {"SLH-DSA-SHA2-128f", "sha256"}, {"SLH-DSA-SHAKE-128f", "sha256"}} {
		t.Run(v.algorithm, func(t *testing.T) {
			dir := t.TempDir()
			key := filepath.Join(dir, "key.pem")
			cert := filepath.Join(dir, "cert.pem")
			pub := filepath.Join(dir, "pub.der")
			msg := filepath.Join(dir, "message.bin")
			signed := filepath.Join(dir, "cms.der")
			verified := filepath.Join(dir, "verified.bin")
			message := []byte("真实CMS输入：密评😀\x00\xef\xbb\xbf")
			if e := os.WriteFile(msg, message, 0600); e != nil {
				t.Fatal(e)
			}
			pqcParamCommand(t, "req", "-x509", "-newkey", v.algorithm, "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=local-pqc-profile-test")
			pqcParamCommand(t, "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub)
			pqcParamCommand(t, "cms", "-sign", "-binary", "-nodetach", "-nosmimecap", "-md", v.hash, "-in", msg, "-signer", cert, "-inkey", key, "-outform", "DER", "-out", signed)
			pqcParamCommand(t, "cms", "-verify", "-binary", "-noverify", "-inform", "DER", "-in", signed, "-out", verified)
			content, e := os.ReadFile(verified)
			if e != nil || !bytes.Equal(content, message) {
				t.Fatal("native CMS payload mismatch", e)
			}
			keyDER, _ := os.ReadFile(pub)
			spki := pqcParamFields(t, keyDER)
			ka := pqcParamAI(t, spki[0].FullBytes)
			cms, _ := os.ReadFile(signed)
			outer := pqcParamFields(t, cms)
			var wrapped asn1.RawValue
			if _, e = asn1.Unmarshal(outer[1].Bytes, &wrapped); e != nil {
				t.Fatal(e)
			}
			sd := pqcParamFields(t, wrapped.FullBytes)
			signers := pqcParamFields(t, sd[len(sd)-1].FullBytes)
			if len(signers) != 1 {
				t.Fatal("expected one fixture signer")
			}
			si := pqcParamFields(t, signers[0].FullBytes)
			index := 3
			if si[index].Class == 2 && si[index].Tag == 0 {
				index++
			}
			sa := pqcParamAI(t, si[index].FullBytes)
			if !ka.Algorithm.Equal(sa.Algorithm) {
				t.Fatal("native OIDs differ")
			}
			if e = pqcCMSAbsentParameters(ka, sa); e != nil {
				t.Fatal(e)
			}
			// Only mutate the unsigned AlgorithmIdentifier parameter field; the
			// signature OCTET STRING and exact signed attributes remain unchanged.
			beforeSignature := bytes.Clone(si[index+1].FullBytes)
			beforeAttrs := bytes.Clone(si[3].FullBytes)
			bad := sa
			bad.Parameters = asn1.RawValue{FullBytes: asn1.NullBytes}
			badDER := pqcParamDER(t, bad)
			si[index] = asn1.RawValue{FullBytes: badDER}
			roundtrip := pqcParamFields(t, pqcParamPack(t, 16, si))
			if !bytes.Equal(beforeSignature, roundtrip[index+1].FullBytes) || !bytes.Equal(beforeAttrs, roundtrip[3].FullBytes) {
				t.Fatal("fixture changed the signed bytes")
			}
			// Previous local preflight compared only the two OIDs and would not catch
			// this parameter difference. Do not equate that with full gmsm acceptance.
			parsed := pqcParamAI(t, roundtrip[index].FullBytes)
			if !ka.Algorithm.Equal(parsed.Algorithm) {
				t.Fatal("counterexample changed OID")
			}
			if e = pqcCMSAbsentParameters(ka, parsed); e == nil {
				t.Fatal("NULL signature parameters accepted")
			}
			ka.Parameters = asn1.RawValue{FullBytes: asn1.NullBytes}
			if e = pqcCMSAbsentParameters(ka, sa); e == nil {
				t.Fatal("NULL public-key parameters accepted")
			}
		})
	}
}
