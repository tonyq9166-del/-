package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// These tests use the actual dispatcher and pinned native primitives. They must
// run with the full engine under its declared Go toolchain, not with mocks.
func TestR2BZUCCommandFixtures(t *testing.T) {
	raw, err := os.ReadFile("../../tests/data/r2b_zuc_commands_20260920.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Cases []struct {
			ID            string          `json:"id"`
			Request       json.RawMessage `json:"request"`
			ExpectedHex   *string         `json:"expectedHex"`
			ExpectedError string          `json:"expectedError"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures.Cases) == 0 {
		t.Fatal("empty command fixture set")
	}
	for _, tc := range fixtures.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			req, err := readNativeRequest(bytes.NewReader(tc.Request))
			if err != nil {
				t.Fatalf("request decoding: %v", err)
			}
			data, err := handle(req)
			if tc.ExpectedError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.ExpectedError) || data != nil {
					t.Fatalf("expected error %q with no result, got data=%#v, err=%v", tc.ExpectedError, data, err)
				}
				return
			}
			if tc.ExpectedHex == nil || err != nil {
				t.Fatalf("missing expectation or command failed: %v", err)
			}
			encodedOutput, ok := data["output"].(string)
			if !ok {
				t.Fatalf("missing byte output: %#v", data)
			}
			output, err := base64.StdEncoding.Strict().DecodeString(encodedOutput)
			if err != nil || hex.EncodeToString(output) != *tc.ExpectedHex {
				t.Fatalf("expected %s, got %x, err=%v", *tc.ExpectedHex, output, err)
			}
		})
	}
}

func TestR2BZUCTagDefaultsAndExplicitSizes(t *testing.T) {
	for _, keySize := range []int{16, 32} {
		ivSize, defaultSize, sizes := 16, 4, []int{0, 4}
		if keySize == 32 {
			ivSize, defaultSize, sizes = 23, 16, []int{0, 4, 8, 16}
		}
		var defaultTag string
		for _, tagSize := range sizes {
			t.Run(fmt.Sprintf("key%d/tag%d", keySize, tagSize), func(t *testing.T) {
				data, err := handle(request{Command: "zucMac", Key: encoded(make([]byte, keySize)), IV: encoded(make([]byte, ivSize)), Input: encoded([]byte{0, 0xff, 1}), TagSize: tagSize})
				if err != nil {
					t.Fatal(err)
				}
				value, ok := data["output"].(string)
				if !ok {
					t.Fatalf("missing MAC output: %#v", data)
				}
				tag, err := base64.StdEncoding.Strict().DecodeString(value)
				want := tagSize
				if want == 0 {
					want = defaultSize
					defaultTag = value
				}
				if err != nil || len(tag) != want {
					t.Fatalf("requested %d bytes, got %x, err=%v", want, tag, err)
				}
				if tagSize == defaultSize && value != defaultTag {
					t.Fatal("explicit default changed MAC bytes")
				}
			})
		}
	}
}
