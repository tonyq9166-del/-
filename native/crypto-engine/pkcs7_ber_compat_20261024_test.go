package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/emmansun/gmsm/pkcs7"
)

func TestPKCS7BEREnvelopeLengthCompatibility20261024(t *testing.T) {
	var fixture struct {
		Records []struct {
			Mode, CMS, Content string
			Baseline           struct {
				OK   bool `json:"ok"`
				Data struct {
					Verified bool `json:"verified"`
				} `json:"data"`
			} `json:"baseline"`
		} `json:"records"`
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "scripts", "fixtures", "pdf-cms-ber-reference-20261024.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Records) != 6 {
		t.Fatalf("unexpected fixture count %d", len(fixture.Records))
	}
	for _, item := range fixture.Records {
		t.Run(item.Mode, func(t *testing.T) {
			original, err := base64.StdEncoding.DecodeString(item.CMS)
			if err != nil {
				t.Fatal(err)
			}
			before := bytes.Clone(original)
			value, err := handle(request{Command: "pkcs7Verify", Signature: item.CMS, Input: item.Content, Detached: true})
			if item.Mode == "signedattrs-leading-zero" {
				if err == nil || !strings.Contains(err.Error(), "original signedAttrs must be DER") {
					t.Fatalf("new leading-zero length inside protected attrs was repaired: %v %v", value, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !requireBool(t, value, "verified") {
				t.Fatalf("original BER CMS math rejected: %v", value)
			}
			if item.Mode == "signedattrs-ber" {
				rows := value["signerDetails"].([]map[string]any)
				row := rows[0]
				if row["attributesEncoding"].(map[string]any)["status"] != "non-der-compatible" {
					t.Fatal("BER attributes wrapper was not explicitly identified")
				}
				received := requireDecoded(t, row["signedAttributes"].(string), "received signedAttrs")
				actual := requireDecoded(t, row["actualSignatureInput"].(string), "actual DER SET")
				if len(received) < 2 || received[0] != 160 || received[1] != 128 || actual[0] != 49 || bytes.Equal(received[1:], actual[1:]) {
					t.Fatal("received BER wrapper and normative DER signature input were conflated")
				}
			}
			if item.Mode != "long-length" && (!item.Baseline.OK || !item.Baseline.Data.Verified) {
				t.Fatal("previously accepted BER compatibility baseline missing")
			}
			parsed, err := pkcs7.Parse(original)
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed.Signers) != 1 {
				t.Fatal("wrong signer count")
			}
			if !bytes.Equal(original, before) {
				t.Fatal("original CMS bytes changed")
			}
			content, err := base64.StdEncoding.DecodeString(item.Content)
			if err != nil {
				t.Fatal(err)
			}
			content[13] ^= 1
			bad, err := handle(request{Command: "pkcs7Verify", Signature: item.CMS, Input: encoded(content), Detached: true})
			if err != nil {
				t.Fatal(err)
			}
			if requireBool(t, bad, "verified") {
				t.Fatal("tampered original content was accepted")
			}
		})
	}
}

func TestPKCS7BERLengthAndEOCAreBounded20261024(t *testing.T) {
	for name, input := range map[string][]byte{
		"truncated_length":              {0x30, 0x84},
		"truncated_leading_zero_length": {0x30, 0x84, 0, 0, 0},
		"too_many_length_octets":        {0x30, 0x85, 0, 0, 0, 0, 0},
		"signed_31_bit_limit":           {0x30, 0x84, 0x80, 0, 0, 0},
		"length_exceeds_input":          {0x30, 0x84, 0, 0, 0, 0xff},
		"primitive_indefinite":          {0x04, 0x80, 1, 0, 0},
		"unexpected_eoc":                {0x30, 2, 0, 0},
		"missing_eoc":                   {0x30, 0x80, 2, 1, 1},
		"cross_parent_boundary":         {0x30, 3, 4, 3, 1, 2, 3},
		"empty_indefinite_not_a_cms":    {0x30, 0x80, 0, 0},
		"truncated_high_tag":            {0x1f, 0x80},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if value := recover(); value != nil {
					t.Fatalf("malformed BER panicked: %v", value)
				}
			}()
			if _, err := pkcs7.Parse(input); err == nil {
				t.Fatal("malformed CMS accepted")
			}
		})
	}
	input := []byte{2, 1, 1}
	for i := 0; i < 66; i++ {
		input = append(append([]byte{0x30, 0x80}, input...), 0, 0)
	}
	if _, err := pkcs7.Parse(input); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("depth budget missing: %v", err)
	}
}
