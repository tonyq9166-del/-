package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/smx509"
)

func r2Name(t *testing.T, text string, tag int, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	attribute, err := asn1.Marshal(struct {
		OID   asn1.ObjectIdentifier
		Value asn1.RawValue
	}{oid, asn1.RawValue{Class: 0, Tag: tag, Bytes: []byte(text)}})
	if err != nil {
		t.Fatal(err)
	}
	rdn, err := asn1.MarshalWithParams([]asn1.RawValue{{FullBytes: attribute}}, "set")
	if err != nil {
		t.Fatal(err)
	}
	name, err := asn1.Marshal([]asn1.RawValue{{FullBytes: rdn}})
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func TestCMSIssuerNameSemantics20261024(t *testing.T) {
	cn, private := asn1.ObjectIdentifier{2, 5, 4, 3}, asn1.ObjectIdentifier{1, 2, 3, 4}
	for _, c := range []struct {
		name, left, right string
		leftTag, rightTag int
		oid               asn1.ObjectIdentifier
		expected          bool
	}{
		{"original", "Timestamp Test Root", "Timestamp Test Root", 12, 12, cn, true},
		{"DirectoryString tag", "Timestamp Test Root", "Timestamp Test Root", 12, 19, cn, true},
		{"case", "Timestamp Test Root", "TIMESTAMP TEST ROOT", 12, 12, cn, true},
		{"spaces", "Timestamp Test Root", "  Timestamp   Test  Root ", 12, 12, cn, true},
		{"Unicode full fold", "Straße", "STRASSE", 12, 12, cn, true},
		{"Unicode NFKC", "Ｆｏｏ", "foo", 12, 12, cn, true},
		{"different issuer", "Timestamp Test Root", "Different Timestamp Root", 12, 12, cn, false},
		{"unknown OID case exact", "PrivateName", "PRIVATENAME", 12, 12, private, false},
		{"unknown OID tag exact", "PrivateName", "PrivateName", 12, 19, private, false},
		{"unknown OID exact", "PrivateName", "PrivateName", 12, 12, private, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := pkcs7.IssuerNamesEqual(r2Name(t, c.left, c.leftTag, c.oid), r2Name(t, c.right, c.rightTag, c.oid)); got != c.expected {
				t.Fatalf("match=%v want=%v", got, c.expected)
			}
		})
	}
	a, b := r2Name(t, "First", 12, cn), r2Name(t, "Second", 12, cn)
	rdn := func(data []byte) asn1.RawValue {
		var root asn1.RawValue
		if _, e := asn1.Unmarshal(data, &root); e != nil {
			t.Fatal(e)
		}
		var result asn1.RawValue
		if _, e := asn1.Unmarshal(root.Bytes, &result); e != nil {
			t.Fatal(e)
		}
		return result
	}
	marshal := func(v any) []byte {
		b, e := asn1.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	left, right := marshal([]asn1.RawValue{rdn(a), rdn(b)}), marshal([]asn1.RawValue{rdn(b), rdn(a)})
	if pkcs7.IssuerNamesEqual(left, right) {
		t.Fatal("RDN sequence order was ignored")
	}
	if pkcs7.IssuerNamesEqual(a, append(append([]byte{}, a...), 0)) {
		t.Fatal("trailing bytes accepted")
	}
	if pkcs7.IssuerNamesEqual([]byte{0x30, 0x80}, []byte{0x30, 0x80}) {
		t.Fatal("malformed Name accepted")
	}
	if pkcs7.IssuerNamesEqual(a, r2Name(t, "First", 12, asn1.ObjectIdentifier{2, 5, 4, 11})) {
		t.Fatal("attribute OID ignored")
	}
}

func TestCMSSignerSelectionNameAndAmbiguity20261024(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(23), Subject: pkix.Name{CommonName: "Timestamp Test Root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	certificateBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := smx509.ParseCertificate(certificateBytes)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.NewSignedData([]byte("TEST_ONLY original CMS content\x00"))
	if err != nil {
		t.Fatal(err)
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err = signed.AddSigner(certificate, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	der, err := signed.Finish()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, text string
		tag        int
		want       bool
	}{
		{"original", "Timestamp Test Root", 12, true}, {"different-tag", "Timestamp Test Root", 19, true}, {"case", "TIMESTAMP TEST ROOT", 12, true}, {"spaces", " Timestamp  Test Root ", 12, true}, {"wrong-issuer", "Other issuer", 12, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, e := pkcs7.Parse(der)
			if e != nil {
				t.Fatal(e)
			}
			c.Signers[0].IssuerAndSerialNumber.IssuerName = asn1.RawValue{FullBytes: r2Name(t, row.text, row.tag, asn1.ObjectIdentifier{2, 5, 4, 3})}
			if e = validatePQCCMSSigners(c); e != nil {
				t.Fatal(e)
			}
			if got := c.Verify() == nil; got != row.want {
				t.Fatalf("Verify=%v want=%v", got, row.want)
			}
		})
	}
	for _, kind := range []string{"serial", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			c, e := pkcs7.Parse(der)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "serial" {
				c.Signers[0].IssuerAndSerialNumber.SerialNumber = big.NewInt(24)
			} else {
				c.Certificates = append(c.Certificates, certificate)
				if validatePQCCMSSigners(c) == nil {
					t.Fatal("PQC precheck accepted ambiguous signer")
				}
			}
			if c.Verify() == nil {
				t.Fatal("Verify accepted mismatching or ambiguous signer")
			}
		})
	}
}
