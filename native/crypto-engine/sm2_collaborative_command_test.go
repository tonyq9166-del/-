package main

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"github.com/emmansun/gmsm/sm2"
	"math/big"
	"strings"
	"testing"
)

func TestCollaborativeScalarHexPadding(t *testing.T) {
	for _, text := range []string{"1", "f", "ff", strings.Repeat("f", 63), strings.Repeat("f", 64)} {
		value, _ := new(big.Int).SetString(text, 16)
		if actual := collaborativeScalarHex(value); actual != strings.Repeat("0", 64-len(text))+text {
			t.Fatalf("scalar Hex width mismatch: %q", actual)
		}
	}
}

func TestCollaborativeCommandModes(t *testing.T) {
	for _, profile := range []string{"sm2-consultation", "mobile-consultation"} {
		for _, mode := range []string{"general", "confirmed", "blind"} {
			req := request{Command: "sm2CollaborativeDemo", ParameterSet: profile, Purpose: mode, Input: "bWVzc2FnZQ==", MessageConfirmed: true}
			result, err := handle(req)
			if profile == "sm2-consultation" && mode == "blind" {
				if err == nil {
					t.Fatal("unsupported profile")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"signatureRHex", "signatureSHex"} {
				if len(result[field].(string)) != 64 {
					t.Fatalf("%s must retain its 32-byte width", field)
				}
			}
			p, _ := base64.StdEncoding.DecodeString(result["publicKey"].(string))
			sig, _ := base64.StdEncoding.DecodeString(result["signature"].(string))
			x, y, _ := coPoint(p)
			if !sm2.VerifyASN1WithSM2(&ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}, nil, []byte("message"), sig) {
				t.Fatal("bad command signature")
			}
			trace := result["trace"].([]map[string]any)
			for _, entry := range trace {
				fields := entry["fields"].(map[string]any)
				for _, secret := range []string{"d1", "d2", "k1", "k2", "k3"} {
					if _, ok := fields[secret]; ok {
						t.Fatal("secret exposed")
					}
				}
				if mode == "blind" {
					for _, hidden := range []string{"M", "e", "ZA"} {
						if _, ok := fields[hidden]; ok {
							t.Fatal("blind input leaked")
						}
					}
				}
			}
			if profile == "mobile-consultation" && mode == "confirmed" {
				fields := trace[2]["fields"].(map[string]any)
				if fields["e"] != nil || fields["ZA"] == nil || fields["M"] == nil {
					t.Fatal("mobile confirmation shape")
				}
			}
		}
	}
}
func TestCollaborativeCommandReject(t *testing.T) {
	for _, req := range []request{{ParameterSet: "unknown", Purpose: "general"}, {ParameterSet: "mobile-consultation", Purpose: "confirmed"}, {ParameterSet: "sm2-consultation", Purpose: "general", Input: "?"}, {ParameterSet: "sm2-consultation", Purpose: "general", UserPrivate: "AA=="}} {
		if _, err := handleCollaborativeDemo(req); err == nil {
			t.Fatal("invalid request accepted")
		}
	}
	var req request
	decoder := json.NewDecoder(strings.NewReader(`{"command":"sm2CollaborativeDemo","messageConfirmed":"true"}`))
	if err := decoder.Decode(&req); err == nil {
		t.Fatal("boolean coercion")
	}
}
