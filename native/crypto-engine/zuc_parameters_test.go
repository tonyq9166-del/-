package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// This file and zuc_parameters.go can be tested independently of the engine.
// Such a run validates only the production preflight helper, not ZUC primitives.
func TestR2BZUCParameterProfiles(t *testing.T) {
	for _, command := range []string{"zucCrypt", "zucMac"} {
		for _, keySize := range []int{16, 32} {
			ivSize := 16
			if keySize == 32 {
				ivSize = 23
			}
			for tagSize := -1; tagSize <= 33; tagSize++ {
				t.Run(fmt.Sprintf("%s/key%d/tag%d", command, keySize, tagSize), func(t *testing.T) {
					key, iv := bytes.Repeat([]byte{0xa5}, keySize), bytes.Repeat([]byte{0x5a}, ivSize)
					beforeKey, beforeIV := append([]byte(nil), key...), append([]byte(nil), iv...)
					valid := command == "zucCrypt" || tagSize == 0 || tagSize == 4 || (keySize == 32 && (tagSize == 8 || tagSize == 16))
					err := validateZUCParameters(command, key, iv, tagSize)
					if (err == nil) != valid {
						t.Fatalf("valid=%v, got %v", valid, err)
					}
					if err != nil && !strings.Contains(err.Error(), "标签长度") {
						t.Fatalf("tag error must identify its field: %v", err)
					}
					if !bytes.Equal(key, beforeKey) || !bytes.Equal(iv, beforeIV) {
						t.Fatal("preflight changed input bytes")
					}
				})
			}
		}
	}
}

func TestR2BZUCKeyAndIVBoundaries(t *testing.T) {
	for _, command := range []string{"zucCrypt", "zucMac"} {
		for keySize := 0; keySize <= 33; keySize++ {
			for ivSize := 0; ivSize <= 25; ivSize++ {
				valid := keySize == 16 && ivSize == 16 || keySize == 32 && ivSize == 23
				err := validateZUCParameters(command, make([]byte, keySize), make([]byte, ivSize), 0)
				if (err == nil) != valid {
					t.Fatalf("%s key=%d IV=%d: valid=%v, got %v", command, keySize, ivSize, valid, err)
				}
				if err != nil && !strings.Contains(err.Error(), "密钥") && !strings.Contains(err.Error(), "IV") {
					t.Fatalf("length error must identify its field: %v", err)
				}
			}
		}
	}
	if err := validateZUCParameters("zucAuthSeal", make([]byte, 16), make([]byte, 16), 8); err == nil {
		t.Fatal("ordinary helper must not silently accept an authenticated command")
	}
}
