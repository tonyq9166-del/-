package main

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"

	"github.com/emmansun/gmsm/pkcs"
)

func TestCMSEnvelopedPDFRecipientNameEquivalence(t *testing.T) {
	m := cmsPDFTestIdentity(t)
	base := cmsPDFTestRequest(t, m, pkcs.AES128CBC, cmsPDFTestPayload())
	for _, test := range []struct {
		name, text                    string
		tag                           int
		wrongSerial, duplicate, valid bool
	}{
		{"utf8", m.cert.Subject.CommonName, 12, false, false, true},
		{"printable", m.cert.Subject.CommonName, 19, false, false, true},
		{"case", strings.ToUpper(m.cert.Subject.CommonName), 12, false, false, true},
		{"spaces", " " + strings.ReplaceAll(m.cert.Subject.CommonName, " ", "  ") + " ", 12, false, false, true},
		{"different-name", "different TEST ONLY recipient", 12, false, false, false},
		{"different-serial", m.cert.Subject.CommonName, 12, true, false, false},
		{"ambiguous-equivalent-recipients", m.cert.Subject.CommonName, 12, false, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrapper, envelope := cmsPDFTestOpen(t, base)
			originalEncryptedKey := append([]byte(nil), envelope.Recipients[0].EncryptedKey...)
			originalEncryptedContent := append([]byte(nil), envelope.EncryptedContent.Content.Bytes...)
			name := pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{Tag: test.tag, Bytes: []byte(test.text)}}}}
			envelope.Recipients[0].Identifier.Issuer = asn1.RawValue{FullBytes: cmsPDFTestMarshal(t, name)}
			if test.wrongSerial {
				envelope.Recipients[0].Identifier.Serial = new(big.Int).Add(m.cert.SerialNumber, big.NewInt(1))
			}
			if test.duplicate {
				envelope.Recipients = append(envelope.Recipients, envelope.Recipients[0])
			}
			req := cmsPDFTestWrite(t, base, wrapper, envelope)
			if test.valid {
				got, err := handleCMSEnvelopedPDF(req)
				if err != nil || got["content"] != encoded(cmsPDFTestPayload()) {
					t.Fatalf("equivalent Name did not select actual recipient: %v %v", got, err)
				}
			} else {
				cmsPDFTestReject(t, req, !test.duplicate)
			}
			if !bytes.Equal(originalEncryptedKey, envelope.Recipients[0].EncryptedKey) || !bytes.Equal(originalEncryptedContent, envelope.EncryptedContent.Content.Bytes) {
				t.Fatal("identifier test rewrote encrypted bytes")
			}
		})
	}
}
