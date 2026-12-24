package main

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/emmansun/gmsm/mldsa"
	"github.com/emmansun/gmsm/slhdsa"
	"github.com/emmansun/gmsm/smx509"
)

func pqcTestKey(t *testing.T, name string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch name {
	case "ML-DSA-44":
		key, err = mldsa.GenerateKey44(rand.Reader)
	case "ML-DSA-65":
		key, err = mldsa.GenerateKey65(rand.Reader)
	case "ML-DSA-87":
		key, err = mldsa.GenerateKey87(rand.Reader)
	case "SLH-DSA-SHA2-128s":
		key, err = slhdsa.SLHDSA128SmallSHA2.GenerateKey(rand.Reader)
	case "SLH-DSA-SHA2-128f":
		key, err = slhdsa.SLHDSA128FastSHA2.GenerateKey(rand.Reader)
	case "SLH-DSA-SHA2-192s":
		key, err = slhdsa.SLHDSA192SmallSHA2.GenerateKey(rand.Reader)
	case "SLH-DSA-SHA2-192f":
		key, err = slhdsa.SLHDSA192FastSHA2.GenerateKey(rand.Reader)
	case "SLH-DSA-SHA2-256s":
		key, err = slhdsa.SLHDSA256SmallSHA2.GenerateKey(rand.Reader)
	case "SLH-DSA-SHA2-256f":
		key, err = slhdsa.SLHDSA256FastSHA2.GenerateKey(rand.Reader)
	case "SLH-DSA-SHAKE-128s":
		key, err = slhdsa.SLHDSA128SmallSHAKE.GenerateKey(rand.Reader)
	case "SLH-DSA-SHAKE-128f":
		key, err = slhdsa.SLHDSA128FastSHAKE.GenerateKey(rand.Reader)
	case "SLH-DSA-SHAKE-192s":
		key, err = slhdsa.SLHDSA192SmallSHAKE.GenerateKey(rand.Reader)
	case "SLH-DSA-SHAKE-192f":
		key, err = slhdsa.SLHDSA192FastSHAKE.GenerateKey(rand.Reader)
	case "SLH-DSA-SHAKE-256s":
		key, err = slhdsa.SLHDSA256SmallSHAKE.GenerateKey(rand.Reader)
	case "SLH-DSA-SHAKE-256f":
		key, err = slhdsa.SLHDSA256FastSHAKE.GenerateKey(rand.Reader)
	default:
		t.Fatalf("unknown test key %s", name)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func pqcTestCert(t *testing.T, key crypto.Signer, usage x509.KeyUsage) ([]byte, []byte) {
	t.Helper()
	template := &smx509.Certificate{SerialNumber: big.NewInt(73), Subject: pkix.Name{CommonName: "PUBLIC TEST ONLY - not trusted"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: usage}
	der, err := smx509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := smx509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return der, spki
}

func pqcTestInspect(t *testing.T, cert, issuer []byte) map[string]any {
	t.Helper()
	r, err := handle(request{Command: "pqcInspect", Certificate: encoded(cert), PublicKey: encoded(issuer)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPQCAllPureCertificateSignatures(t *testing.T) {
	for i := 17; i <= 31; i++ {
		p := pqcAlgorithm(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, i})
		t.Run(p.Name, func(t *testing.T) {
			key := pqcTestKey(t, p.Name)
			cert, issuer := pqcTestCert(t, key, x509.KeyUsageDigitalSignature)
			without := pqcTestInspect(t, cert, nil)
			if without["verified"] != nil || without["verificationAttempted"] != false || without["trusted"] != false {
				t.Fatalf("unexpected automatic trust/verification: %#v", without)
			}
			got := pqcTestInspect(t, cert, issuer)
			if got["verified"] != true || got["profileValid"] != true || got["trusted"] != false {
				t.Fatalf("valid signature rejected: %#v", got)
			}
			cert[len(cert)-1] ^= 1
			if got = pqcTestInspect(t, cert, issuer); got["verified"] != false || got["verificationAttempted"] != true {
				t.Fatalf("tampered signature accepted: %#v", got)
			}
		})
	}
}

func pqcWrapSequence(t *testing.T, fields []asn1.RawValue) []byte {
	t.Helper()
	var body []byte
	for _, f := range fields {
		body = append(body, f.FullBytes...)
	}
	der, err := asn1.Marshal(asn1.RawValue{Class: 0, Tag: 16, IsCompound: true, Bytes: body})
	if err != nil {
		t.Fatal(err)
	}
	return der
}
func pqcRaw(t *testing.T, value any) asn1.RawValue {
	t.Helper()
	b, e := asn1.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	return asn1.RawValue{FullBytes: b}
}
func pqcModifySPKI(t *testing.T, cert []byte, key crypto.Signer, oid asn1.ObjectIdentifier, public []byte, params asn1.RawValue) []byte {
	t.Helper()
	outer, e := pqcSequence(cert)
	if e != nil {
		t.Fatal(e)
	}
	tbs, e := pqcSequence(outer[0].FullBytes)
	if e != nil {
		t.Fatal(e)
	}
	spkiIndex := 5
	if tbs[0].Class == 2 {
		spkiIndex = 6
	}
	tbs[spkiIndex] = pqcRaw(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: params}, asn1.BitString{Bytes: public, BitLength: len(public) * 8}})
	tbsDER := pqcWrapSequence(t, tbs)
	payload := tbsDER
	var opts crypto.SignerOpts = crypto.Hash(0)
	if _, ok := key.(*rsa.PrivateKey); ok {
		// pqcTestCert uses SHA256WithRSA for this test issuer. Sign exactly the
		// original TBSCertificate DER with that real algorithm, not RSA raw bytes.
		digest := sha256.Sum256(tbsDER)
		payload = digest[:]
		opts = crypto.SHA256
	}
	sig, e := key.Sign(rand.Reader, payload, opts)
	if e != nil {
		t.Fatal(e)
	}
	outer[0] = asn1.RawValue{FullBytes: tbsDER}
	outer[2] = pqcRaw(t, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8})
	return pqcWrapSequence(t, outer)
}

func TestPQCProfilesAndBoundaries(t *testing.T) {
	key := pqcTestKey(t, "ML-DSA-44")
	cert, issuer := pqcTestCert(t, key, x509.KeyUsageDigitalSignature)
	t.Run("wrong issuer", func(t *testing.T) {
		other := pqcTestKey(t, "ML-DSA-44")
		_, spki := pqcTestCert(t, other, x509.KeyUsageDigitalSignature)
		if pqcTestInspect(t, cert, spki)["verified"] != false {
			t.Fatal("wrong issuer accepted")
		}
	})
	t.Run("forbidden key usage", func(t *testing.T) {
		invalid, spki := pqcTestCert(t, key, x509.KeyUsageKeyEncipherment)
		got := pqcTestInspect(t, invalid, spki)
		if got["profileValid"] != false || got["verificationAttempted"] != false {
			t.Fatalf("invalid usage accepted %#v", got)
		}
	})
	t.Run("no key usage permitted", func(t *testing.T) {
		noKU, spki := pqcTestCert(t, key, 0)
		got := pqcTestInspect(t, noKU, spki)
		if got["keyUsagePresent"] != false || got["verified"] != true {
			t.Fatal(got)
		}
	})
	t.Run("trailing DER", func(t *testing.T) {
		if _, err := handle(request{Command: "pqcInspect", Certificate: encoded(append(cert, 0))}); err == nil {
			t.Fatal("trailing bytes accepted")
		}
	})
	t.Run("unconsumed TBS field", func(t *testing.T) {
		outer, _ := pqcSequence(cert)
		tbs, _ := pqcSequence(outer[0].FullBytes)
		tbs = append(tbs, pqcRaw(t, asn1.NullRawValue))
		outer[0] = asn1.RawValue{FullBytes: pqcWrapSequence(t, tbs)}
		if _, err := handle(request{Command: "pqcInspect", Certificate: encoded(pqcWrapSequence(t, outer))}); err == nil {
			t.Fatal("unconsumed TBS accepted")
		}
	})
	t.Run("signature NULL parameters forbidden", func(t *testing.T) {
		outer, _ := pqcSequence(cert)
		tbs, _ := pqcSequence(outer[0].FullBytes)
		ai := pqcRaw(t, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, Parameters: asn1.NullRawValue})
		tbs[2] = ai
		outer[0] = asn1.RawValue{FullBytes: pqcWrapSequence(t, tbs)}
		outer[1] = ai
		got, err := handle(request{Command: "pqcInspect", Certificate: encoded(pqcWrapSequence(t, outer)), PublicKey: encoded(issuer)})
		if err == nil && got["profileValid"] != false {
			t.Fatal("NULL signature parameters accepted")
		}
	})
	t.Run("short signature", func(t *testing.T) {
		outer, _ := pqcSequence(cert)
		outer[2] = pqcRaw(t, asn1.BitString{Bytes: []byte{1}, BitLength: 8})
		if pqcTestInspect(t, pqcWrapSequence(t, outer), issuer)["profileValid"] != false {
			t.Fatal("short signature accepted")
		}
	})
	t.Run("limits", func(t *testing.T) {
		if _, err := handle(request{Command: "pqcInspect", Certificate: encoded(make([]byte, (1<<20)+1))}); err == nil {
			t.Fatal("oversize accepted")
		}
	})
	t.Run("truncated public key", func(t *testing.T) {
		bad := pqcModifySPKI(t, cert, key, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, make([]byte, 1311), asn1.RawValue{})
		got, err := handle(request{Command: "pqcInspect", Certificate: encoded(bad)})
		if err == nil && got["profileValid"] != false {
			t.Fatal("invalid key length accepted")
		}
	})
	t.Run("NULL parameters forbidden", func(t *testing.T) {
		bad := pqcModifySPKI(t, cert, key, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, make([]byte, 1312), asn1.NullRawValue)
		got, err := handle(request{Command: "pqcInspect", Certificate: encoded(bad)})
		if err == nil && got["profileValid"] != false {
			t.Fatal("NULL parameters accepted")
		}
	})
	t.Run("HashMLDSA forbidden", func(t *testing.T) {
		bad := pqcModifySPKI(t, cert, key, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 32}, make([]byte, 1312), asn1.RawValue{})
		if pqcTestInspect(t, bad, issuer)["profileValid"] != false {
			t.Fatal("HashMLDSA accepted")
		}
	})
	for i := 35; i <= 46; i++ {
		t.Run("HashSLHDSA profile "+strconv.Itoa(i), func(t *testing.T) {
			p := pqcAlgorithm(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, i})
			converted := pqcModifySPKI(t, cert, key, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, i}, make([]byte, p.PublicKeyBytes), asn1.RawValue{})
			got := pqcTestInspect(t, converted, issuer)
			if got["profileValid"] != true || got["verified"] != true {
				t.Fatalf("pure MLDSA outer signature should remain verifiable: %#v", got)
			}
			fields, _ := pqcSequence(converted)
			tbs, _ := pqcSequence(fields[0].FullBytes)
			spki := tbs[6].FullBytes
			got = pqcTestInspect(t, cert, spki)
			if got["signatureStatus"] != "profile-invalid" || got["verified"] != nil {
				t.Fatalf("HashSLHDSA issuer incorrectly matched to MLDSA signature: %#v", got)
			}
			// Matching HashSLH identifiers with a correctly sized, synthetic
			// signature exercise profile inspection only. No HashSLH mathematics
			// is implemented or claimed for this deliberately unverified fixture.
			ai := pqcRaw(t, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, i}})
			tbs[2] = ai
			fields[0] = asn1.RawValue{FullBytes: pqcWrapSequence(t, tbs)}
			fields[1] = ai
			fields[2] = pqcRaw(t, asn1.BitString{Bytes: make([]byte, p.SignatureBytes), BitLength: p.SignatureBytes * 8})
			got = pqcTestInspect(t, pqcWrapSequence(t, fields), spki)
			if got["signatureStatus"] != "unsupported" || got["verified"] != nil || got["verificationAttempted"] != false {
				t.Fatalf("HashSLH falsely verified or profile mismatch: %#v", got)
			}
		})
	}
	for i := 1; i <= 3; i++ {
		t.Run("MLKEM profile "+strconv.Itoa(i), func(t *testing.T) {
			oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, i}
			p := pqcAlgorithm(oid)
			kemTemplate, _ := pqcTestCert(t, key, x509.KeyUsageKeyEncipherment)
			converted := pqcModifySPKI(t, kemTemplate, key, oid, make([]byte, p.PublicKeyBytes), asn1.RawValue{})
			got := pqcTestInspect(t, converted, issuer)
			if got["profileValid"] != true || got["verified"] != true {
				t.Fatalf("MLKEM subject MLDSA signature rejected %#v", got)
			}
			fields, _ := pqcSequence(converted)
			tbs, _ := pqcSequence(fields[0].FullBytes)
			got = pqcTestInspect(t, cert, tbs[6].FullBytes)
			if got["signatureStatus"] != "not-a-signature-key" || got["verified"] != nil {
				t.Fatal("KEM key used as signature key", got)
			}
			bad := make([]byte, p.PublicKeyBytes)
			bad[0] = 255
			bad[1] = 15
			if pqcTestInspect(t, pqcModifySPKI(t, kemTemplate, key, oid, bad, asn1.RawValue{}), nil)["profileValid"] != false {
				t.Fatal("noncanonical MLKEM coefficient accepted")
			}
			if pqcTestInspect(t, pqcModifySPKI(t, cert, key, oid, make([]byte, p.PublicKeyBytes), asn1.RawValue{}), nil)["profileValid"] != false {
				t.Fatal("signature KU on MLKEM accepted")
			}
		})
	}
}

func TestPQCRSAIssuerMLKEMSubject(t *testing.T) {
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	base, spki := pqcTestCert(t, issuer, x509.KeyUsageKeyEncipherment)
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	cert := pqcModifySPKI(t, base, issuer, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, kem.EncapsulationKey().Bytes(), asn1.RawValue{})
	got := pqcTestInspect(t, cert, spki)
	if got["profileValid"] != true || got["verified"] != true || got["trusted"] != false {
		t.Fatalf("RSA issuer on MLKEM subject failed: %#v", got)
	}
	profile := got["signatureAlgorithm"].(pqcProfile)
	if profile.Family != "other" || profile.SignatureSupported {
		t.Fatal("classical RSA falsely labeled a PQC signature algorithm")
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongSPKI := pqcTestCert(t, other, x509.KeyUsageDigitalSignature)
	if pqcTestInspect(t, cert, wrongSPKI)["verified"] != false {
		t.Fatal("wrong RSA issuer accepted")
	}
	cert[len(cert)-1] ^= 1
	if pqcTestInspect(t, cert, spki)["verified"] != false {
		t.Fatal("tampered RSA certificate signature accepted")
	}
}

func TestPQCRejectsMismatchedSLHAlgorithm(t *testing.T) {
	key := pqcTestKey(t, "SLH-DSA-SHA2-128f")
	cert, spki := pqcTestCert(t, key, x509.KeyUsageDigitalSignature)
	if pqcTestInspect(t, cert, spki)["verified"] != true {
		t.Fatal("matching SHA2 parameter rejected")
	}
	outer, _ := pqcSequence(cert)
	tbs, _ := pqcSequence(outer[0].FullBytes)
	// This is not a damaged signature: sign the changed TBS with the real SHA2
	// key while declaring SHAKE (same signature byte count) in BOTH identifiers.
	ai := pqcRaw(t, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}})
	tbs[2] = ai
	tbsDER := pqcWrapSequence(t, tbs)
	sig, err := key.Sign(rand.Reader, tbsDER, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	outer[0] = asn1.RawValue{FullBytes: tbsDER}
	outer[1] = ai
	outer[2] = pqcRaw(t, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8})
	got := pqcTestInspect(t, pqcWrapSequence(t, outer), spki)
	if got["verified"] == true || got["profileValid"] != false || got["verificationAttempted"] != false {
		t.Fatalf("mismatched declared SHAKE signature accepted under SHA2 issuer: %#v", got)
	}
}

func TestPQCCMSAttachedDetachedTamper(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"} {
		t.Run(name, func(t *testing.T) {
			key := pqcTestKey(t, name)
			cert, _ := pqcTestCert(t, key, x509.KeyUsageDigitalSignature)
			private, e := smx509.MarshalPKCS8PrivateKey(key)
			if e != nil {
				t.Fatal(e)
			}
			message := []byte("PQC SignedData TEST ONLY")
			for _, detached := range []bool{false, true} {
				signed, e := handle(request{Command: "pkcs7Sign", Certificate: encoded(cert), PrivateKey: encoded(private), Input: encoded(message), Detached: detached})
				if e != nil {
					t.Fatal(e)
				}
				verify := request{Command: "pkcs7Verify", Signature: requireString(t, signed, "signature"), Detached: detached}
				if detached {
					verify.Input = encoded(message)
				}
				got, e := handle(verify)
				if e != nil || got["verified"] != true {
					t.Fatal("valid CMS rejected", got, e)
				}
				if detached {
					verify.Input = encoded([]byte("altered"))
				} else {
					raw := requireDecoded(t, verify.Signature, "CMS")
					if !bytes.Contains(raw, message) {
						t.Fatal("attached message not found")
					}
					raw = bytes.Replace(raw, message, bytes.Repeat([]byte{'x'}, len(message)), 1)
					verify.Signature = encoded(raw)
				}
				got, e = handle(verify)
				if e == nil && got["verified"] == true {
					t.Fatal("tampered CMS accepted")
				}
			}
		})
	}
}

func TestPQCCMSRejectsMismatchedSLHAlgorithm(t *testing.T) {
	key := pqcTestKey(t, "SLH-DSA-SHA2-128f")
	cert, _ := pqcTestCert(t, key, x509.KeyUsageDigitalSignature)
	private, err := smx509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, detached := range []bool{false, true} {
		signed, err := handle(request{Command: "pkcs7Sign", Certificate: encoded(cert), PrivateKey: encoded(private), Input: encoded([]byte("CMS OID TEST ONLY")), Detached: detached})
		if err != nil {
			t.Fatal(err)
		}
		raw := requireDecoded(t, requireString(t, signed, "signature"), "CMS")
		outer, _ := pqcSequence(raw)
		sd, _ := pqcSequence(outer[1].Bytes)
		var signers []asn1.RawValue
		if _, err = asn1.UnmarshalWithParams(sd[len(sd)-1].FullBytes, &signers, "set"); err != nil {
			t.Fatal(err)
		}
		fields, _ := pqcSequence(signers[0].FullBytes)
		sigIndex := 3
		if fields[3].Class == 2 {
			sigIndex = 4
		}
		fields[sigIndex] = pqcRaw(t, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}})
		// SignerInfo.signatureAlgorithm is not part of signedAttrs. Its OID must
		// still select the exact signature primitive, never only the key family.
		sd[len(sd)-1] = pqcRaw(t, asn1.RawValue{Tag: 17, IsCompound: true, Bytes: pqcWrapSequence(t, fields)})
		outer[1] = pqcRaw(t, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: pqcWrapSequence(t, sd)})
		got, err := handle(request{Command: "pkcs7Verify", Signature: encoded(pqcWrapSequence(t, outer)), Input: encoded([]byte("CMS OID TEST ONLY")), Detached: detached})
		if err == nil && got["verified"] == true {
			t.Fatalf("CMS detached=%v accepted SHAKE declaration with SHA2 signature", detached)
		}
	}
}

// Optional independent implementation acceptance, never reported as performed
// unless PQC_OPENSSL points at an explicitly selected OpenSSL 3.5+ executable.
func TestPQCOpenSSLInterop(t *testing.T) {
	openssl := os.Getenv("PQC_OPENSSL")
	if openssl == "" {
		t.Skip("PQC_OPENSSL unset: independent OpenSSL interop not executed")
	}
	dir := t.TempDir()
	run := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command(openssl, args...)
		cmd.Dir = dir
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("openssl %v: %v\n%s", args, e, out)
		}
		return out
	}
	t.Logf("Independent implementation: %s", run("version"))
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"} {
		t.Run(name, func(t *testing.T) {
			keyPath := filepath.Join(dir, name+".key.pem")
			certPath := filepath.Join(dir, name+".cert.der")
			pubPath := filepath.Join(dir, name+".pub.der")
			run("req", "-x509", "-newkey", name, "-noenc", "-keyout", keyPath, "-out", certPath, "-outform", "DER", "-subj", "/CN=PQC-independent-TEST-ONLY", "-days", "1", "-addext", "keyUsage=digitalSignature")
			run("pkey", "-in", keyPath, "-pubout", "-outform", "DER", "-out", pubPath)
			cert, e := os.ReadFile(certPath)
			if e != nil {
				t.Fatal(e)
			}
			pub, e := os.ReadFile(pubPath)
			if e != nil {
				t.Fatal(e)
			}
			if got := pqcTestInspect(t, cert, pub); got["verified"] != true || got["profileValid"] != true {
				t.Fatalf("OpenSSL certificate rejected: %#v", got)
			}
			cert[len(cert)-1] ^= 1
			if pqcTestInspect(t, cert, pub)["verified"] != false {
				t.Fatal("tampered OpenSSL signature accepted")
			}
			// Reverse direction: OpenSSL checks the engine-library certificate signature,
			// with an explicitly supplied test anchor. This is not production trust.
			localKey := pqcTestKey(t, name)
			localCert, _ := pqcTestCert(t, localKey, x509.KeyUsageDigitalSignature)
			localPath := filepath.Join(dir, name+".local.pem")
			if e = os.WriteFile(localPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: localCert}), 0600); e != nil {
				t.Fatal(e)
			}
			run("verify", "-check_ss_sig", "-trusted", localPath, localPath)
		})
	}
}
