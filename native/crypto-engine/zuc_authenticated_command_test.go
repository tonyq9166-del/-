package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/emmansun/gmsm/zuc"
)

// Exercise the JSON wire fields and the real command dispatcher, not only the
// cryptographic core. Expected bytes are from Appendix C (see the existing
// zuc_aead_standard_test.go for all ten independent published vectors).
func TestZUCAuthenticatedCommandPublishedVectors(t *testing.T) {
	for _, v := range []struct{ name, mode, iv, h, k, k2, p, want string }{
		{"C.2.2", "GXM", "2923be84e16cd6ae529049f1f1bbe9eb", "27bede74018082da87d4e5b69f18bf66", "32070e0f39b7b692b4673edc3184a48e", "", "", "5d8a045ac89a681a4bc910380bbadccf"},
		{"C.3.2", "MUR", "2923be84e16cd6ae529049f1f1bbe9eb", "27bede74018082da87d4e5b69f18bf66", "32070e0f39b7b692b4673edc3184a48e", "27636f4414510d62cc15cfe194ec4f6d", "", "c0016e0772c9983d0fd9fd8c1b012845"},
		{"C.2.3", "GXM", "2d2086832cc2fe3fd18cb51d6c5e99a5", "9d6cb51623fd847f2e45d7f52f900db8", "56131c03e457f6226b5477633b873984", "", "ffffffffffffffffffffffffffffff", "b78e2f30cf70252d58767997f1b086efb30febbfe0c88a1e77b1dde9d45525"},
		{"C.3.3", "MUR", "2d2086832cc2fe3fd18cb51d6c5e99a5", "9d6cb51623fd847f2e45d7f52f900db8", "56131c03e457f6226b5477633b873984", "a88981534db331a386de3e52fb46029b", "ffffffffffffffffffffffffffffff", "234c2d51eaa582da9be3cc3828aa670a7afb7d817efa0777826f1e33a53cf3"},
	} {
		t.Run(v.name, func(t *testing.T) {
			fromHex := func(s string) []byte {
				b, err := hex.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			req := request{Command: "zucAuthSeal", Purpose: v.mode, Key: encoded(fromHex(v.k)), HashKey: encoded(fromHex(v.h)), TagKey: encoded(fromHex(v.k2)), IV: encoded(fromHex(v.iv)), Input: encoded(fromHex(v.p)), TagSize: 16}
			sealed := zucCommandOutput(t, req)
			if !bytes.Equal(sealed, fromHex(v.want)) {
				t.Fatalf("published command output mismatch: %x", sealed)
			}
			req.Command, req.Input = "zucAuthOpen", encoded(sealed)
			if got := zucCommandOutput(t, req); !bytes.Equal(got, fromHex(v.p)) {
				t.Fatal("command decryption mismatch")
			}
		})
	}
}

func zucCommandOutput(t *testing.T, req request) []byte {
	t.Helper()
	wire, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var decoded request
	if err = json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	data, err := handle(decoded)
	if err != nil {
		t.Fatal(err)
	}
	value, ok := data["output"].(string)
	if !ok {
		t.Fatalf("missing string output: %v", data)
	}
	out, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func zucCommandMustFail(t *testing.T, req request) {
	t.Helper()
	data, err := handle(req)
	if err == nil || data != nil {
		t.Fatalf("invalid/authentication-failed command returned data: %v, %v", data, err)
	}
	wire, marshalErr := json.Marshal(response{OK: false, Error: err.Error(), Data: data})
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	var envelope map[string]any
	if json.Unmarshal(wire, &envelope) != nil {
		t.Fatal("invalid response envelope")
	}
	if _, exists := envelope["data"]; exists {
		t.Fatal("failed response exposed data")
	}
}

func TestZUCAuthenticatedCommandLengthsAndTampering(t *testing.T) {
	mutate := func(value string) string {
		b, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 {
			b = []byte{1}
		} else {
			b[len(b)-1] ^= 1
		}
		return encoded(b)
	}
	for _, mode := range []string{"GXM", "MUR"} {
		for size := 8; size <= 16; size++ {
			for _, length := range []int{0, 1, 15, 16, 17, 33} {
				for _, aad := range [][]byte{nil, []byte("metadata")} {
					t.Run(fmt.Sprintf("%s/tag%d/message%d/aad%d", mode, size, length, len(aad)), func(t *testing.T) {
						plain := bytes.Repeat([]byte{0x5a}, length)
						req := request{Command: "zucAuthSeal", Purpose: mode, Key: encoded(bytes.Repeat([]byte{1}, 16)), HashKey: encoded(bytes.Repeat([]byte{2}, 16)), IV: encoded(bytes.Repeat([]byte{3}, 16)), Input: encoded(plain), AAD: encoded(aad), TagSize: size}
						if mode == "MUR" {
							req.TagKey = encoded(bytes.Repeat([]byte{4}, 16))
						}
						sealed := zucCommandOutput(t, req)
						if len(sealed) != length+size {
							t.Fatal("ciphertext/tag boundary is incorrect")
						}
						req.Command, req.Input = "zucAuthOpen", encoded(sealed)
						if !bytes.Equal(zucCommandOutput(t, req), plain) {
							t.Fatal("round trip mismatch")
						}
						for _, field := range []string{"key", "hashKey", "iv", "aad", "tag", "ciphertext", "tagKey", "truncated"} {
							bad := req
							switch field {
							case "key":
								// MUR has no data-key stream bytes to consume for an empty message.
								if mode == "MUR" && length == 0 {
									continue
								}
								// Pick a fixed wrong key with a different used stream prefix.
								// MUR authenticates plaintext, not data-key identity; a
								// one-byte prefix can coincide for two different keys.
								wrongKey := bytes.Repeat([]byte{1}, 16)
								wrongKey[0] ^= 0x80
								bad.Key = encoded(wrongKey)
							case "hashKey":
								// With no message/AAD, changing an unused GHASH key need not change the tag.
								if length == 0 && len(aad) == 0 {
									continue
								}
								bad.HashKey = mutate(bad.HashKey)
							case "iv":
								bad.IV = mutate(bad.IV)
							case "aad":
								bad.AAD = mutate(bad.AAD)
							case "tag":
								bad.Input = mutate(bad.Input)
							case "ciphertext":
								if length == 0 {
									continue
								}
								b := bytes.Clone(sealed)
								b[0] ^= 1
								bad.Input = encoded(b)
							case "tagKey":
								if mode != "MUR" {
									continue
								}
								bad.TagKey = mutate(bad.TagKey)
							case "truncated":
								bad.Input = encoded(sealed[:size-1])
							}
							t.Run(field, func(t *testing.T) { zucCommandMustFail(t, bad) })
						}
					})
				}
			}
		}
	}
}

func TestZUCMURSamePlaintextWithCoincidentStreamPrefix(t *testing.T) {
	key, other := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{1}, 16)
	other[15] ^= 1
	h, k2, iv := bytes.Repeat([]byte{2}, 16), bytes.Repeat([]byte{4}, 16), bytes.Repeat([]byte{3}, 16)
	plain, aad := []byte{0x5a}, []byte("metadata")
	sealed, err := zucAuthenticated("MUR", key, h, k2, iv, plain, aad, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	streamIV := bytes.Clone(iv)
	for i, b := range sealed[len(plain):] {
		streamIV[i] ^= b
	}
	first, err := zuc.NewCipher(key, streamIV)
	if err != nil {
		t.Fatal(err)
	}
	second, err := zuc.NewCipher(other, streamIV)
	if err != nil {
		t.Fatal(err)
	}
	a, b := make([]byte, 16), make([]byte, 16)
	first.XORKeyStream(a, a)
	second.XORKeyStream(b, b)
	if a[0] != b[0] || bytes.Equal(a, b) {
		t.Fatal("fixture must share only its used one-byte stream prefix")
	}
	// The recovered message is unchanged, so its MUR tag remains valid. This
	// is not authentication of altered plaintext and must not become a gate
	// demanding a non-standard binding of the independent data key.
	got, err := zucAuthenticated("MUR", other, h, k2, iv, sealed, aad, 8, true)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("unchanged authenticated plaintext: %x %v", got, err)
	}
	sealed[0] ^= 1
	if got, err = zucAuthenticated("MUR", other, h, k2, iv, sealed, aad, 8, true); err == nil || got != nil {
		t.Fatal("changed plaintext was accepted")
	}
}

func TestZUCAuthenticatedCommandInvalidParameters(t *testing.T) {
	base := request{Command: "zucAuthSeal", Purpose: "GXM", Key: encoded(make([]byte, 16)), HashKey: encoded(make([]byte, 16)), IV: encoded(make([]byte, 16)), TagSize: 16}
	for _, command := range []string{"zucAuthSeal", "zucAuthOpen"} {
		for _, field := range []string{"key", "hashKey", "tagKey", "iv", "input", "aad"} {
			for _, invalid := range []string{"!", "AB=="} {
				t.Run(command+"/badBase64/"+field+"/"+invalid, func(t *testing.T) {
					r := base
					r.Command = command
					switch field {
					case "key":
						r.Key = invalid
					case "hashKey":
						r.HashKey = invalid
					case "tagKey":
						r.TagKey = invalid
					case "iv":
						r.IV = invalid
					case "input":
						r.Input = invalid
					case "aad":
						r.AAD = invalid
					}
					data, err := handle(r)
					if err == nil || data != nil || !strings.Contains(err.Error(), "Base64") {
						t.Fatalf("malformed %s not rejected as Base64: %v", field, err)
					}
				})
			}
		}
		for _, mode := range []string{"GXM", "MUR"} {
			for _, field := range []string{"key", "hashKey", "iv", "tagKey"} {
				for _, length := range []int{0, 1, 15, 17, 32} {
					if mode == "GXM" && field == "tagKey" && length == 0 {
						continue
					}
					r := base
					r.Command = command
					r.Purpose = mode
					if mode == "MUR" {
						r.TagKey = encoded(make([]byte, 16))
					}
					value := encoded(make([]byte, length))
					switch field {
					case "key":
						r.Key = value
					case "hashKey":
						r.HashKey = value
					case "iv":
						r.IV = value
					case "tagKey":
						r.TagKey = value
					}
					t.Run(fmt.Sprintf("%s/%s/%s/%d", command, mode, field, length), func(t *testing.T) { zucCommandMustFail(t, r) })
				}
			}
			for _, size := range []int{-1, 0, 7, 17, 64, 128} {
				r := base
				r.Command = command
				r.Purpose = mode
				r.TagSize = size
				if mode == "MUR" {
					r.TagKey = encoded(make([]byte, 16))
				}
				t.Run(fmt.Sprintf("%s/%s/tag%d", command, mode, size), func(t *testing.T) { zucCommandMustFail(t, r) })
			}
		}
		for _, mode := range []string{"", "gxm", "GXM ", "MUR-256", "GCM"} {
			r := base
			r.Command = command
			r.Purpose = mode
			t.Run(command+"/mode/"+mode, func(t *testing.T) { zucCommandMustFail(t, r) })
		}
	}
}
