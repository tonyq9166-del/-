package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// NIST ACVP public known answers, pinned to repository commit
// ad33b3d9504491767f1aa76382464f3b3fa2359e (2026-07-28).
// Both keyGen and encapsulation use tgId 2 / tcId 26 for ML-KEM-768 and
// tgId 3 / tcId 51 for ML-KEM-1024. Their inputs are different test cases.
// https://github.com/usnistgov/ACVP-Server/blob/ad33b3d9504491767f1aa76382464f3b3fa2359e/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
// https://github.com/usnistgov/ACVP-Server/blob/ad33b3d9504491767f1aa76382464f3b3fa2359e/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
// Public-key/ciphertext SHA-256 digests were computed independently from the
// official expected hex bytes, not from this implementation's output. The
// 32-byte shared-secret answer is compared in full. Tests require no network.
var mlkemACVP = []struct {
	parameterSet, seedHex, publicKeySHA256                       string
	encapPublicKey, randomHex, ciphertextSHA256, sharedSecretHex string
}{
	{
		parameterSet:     "ML-KEM-768",
		seedHex:          "E582B7D75E6C80B05AE392A1FC9F7153B12390FD99930368CC67A768BAEBC8A01CDACB8740C0B87C4A379575F187B367CBFA3B300BF591B109F79816E9CBE8F0",
		publicKeySHA256:  "4158F6AFB5E516C99F1DA07DA8C651348422B17C1F4E9A08AD73FB1F91249B3E",
		encapPublicKey:   "nGg5NUCGkZvHuKVH/xi1Iwdf0XBoVkAJUkieTNE+2LF6gXowduCUe4YOyVWL2dPJTfVBinpzAXY5mcCZlnFc4yqs/vdnpElpkllJzJuBIMt4lTvPb7goJCfLP0y7xQqyMnRJOoun5cCQiBYP2nMbVZgIZ5ErrFMSWycHO7UCr6xedJc+DzYB3FDOCMx/P6RM4zGkP5ZzvnRSleaTB3JkqOI48KkSwKWcRNVh4qi9gxVB/oabMRCwURANs1F/h1EOythlHOSZi7ZIACukGlNR+ipO2UpYy3ByFKWfiHYXbPgvzrmTZJccfAiW6LYsBURGP/EBmDwgRZgczZFz6zO6GEg+2RW9EeqVDbOoeHwQUmMkLjpkx0i4saWUeIDFvziW4ItLmRajn9cML/i9BBorGOJR0WonbjgQCmE+qWqGyzZS3Mg/LTHNn4t55CVBpmdS0ZFDbPW12DUO54Nc2xIoVTksHaXDP9oSrRAo8oBoYaKrnGN4X9EeIgNGMiwlCTargZJUc0qNySQZcayQzaZpatuQ0eMn3Jd4QaujgyTI+yCSeElCADoICOVUbQNFkvA7rMGeMTjJBwzOqAqTPVNsSeR3EJGvinAgfUdFdMZLnxyORyJBdAYRF+mMGIl6exs8RHjGVYwyGomoS2xQiUfLYciSBPvKQ7yqHWiPdosC5Qur6/DF+4lisjVZc8QZP6kuDOS5+Ec+FUgoyYa/Y+HNmFxvBGLJtDdFlNImxembioRJeNuN0oOeJxOKrPdekXY1zsS0B6VPGEwi9imBufRVL7M0/yt/9otHD9YbmTwyWBzA85iBpaanaaYCl/SwV5rL9SqKuxQ4hYhiRcomNuIEmJWeTyhXq5ZwbmQJxBZLqIxxk+Vo5ERhICFabYSZxrS8VZYoqfSBx9tR4uEN8fQzmmR7TMwEBbefcKkMqaitB3iSIrpuZsOv9CthuqY3rxUSbIiy4hCnytnLCMu1Ejp/m7StY9quprQ/mqulYSEoI8uJimdslnstZPS2MzQ5+Jk717GWhySJJuB3qXAEMaWRV7lmjuAittMTQ/FcCPFEiId9+zClUsBvlqFvNUuaPxkJCzKgQ7QyVrpbEIi1akElWIyHRtQJnqIcTzOtjFx8Miht7iynb8JlHVeu6dhHgkrGCbW/1chzFsKv4OFT1jJq+JmH7LcM8KCnf6AA4OCswmheIxdCnDp1E/Qoc8uY9mlwOukUaRkibbWNbCuTtvUMfNq2d7UFlFoPJSOIbBuCpqfMfrqSUQltiDYNfvZHOsvNNZoNIEFLlcIJskE7FIOjoGE4Y3eyjjiWvNjF4mkmgcyAPhaU77bONTCC/8pAeeqbt7ICW8tomQRm7SgDqxFRbYAyXcTN49qeAgZT4ITEX4N8iHEd86pgdXQcEoMSHIscaRATlppislY+VWIGzwgQhIaRx8QI0BhhenMArZQ+GJqbRFEu8TtmmDE5LxMp4qx8YjqgRCIweRObfxwhPpNoLthhZUaDd9QIhDEBY6VTnyd0XmZ631BolrqTOwAuTVCySX7P8J0LvKT35vnbnhDGQ9I3Ab1jheFjz3HB6Rmm4go=",
		randomHex:        "4E77596168711E913965D8175AC3BD76AAB08B7F9385A02AE883CF6C6E17DD81",
		ciphertextSHA256: "6AA5618FA7E32446603B9B828F0367FDE929305F422D29FBBD5E36E98C94F07C",
		sharedSecretHex:  "79D74F6C6C2D916BEC47BD828FD9B67295A37F54927FAB1263C0D122F1C6F1ED",
	},
	{
		parameterSet:     "ML-KEM-1024",
		seedHex:          "F3A706FAF090C03DB506863AB0B20BD8A1627956318E88C67EB875E8E726600935D2BC43DD1CC879F765BF2A0C5E297889DDE910E57E2BB0EAE417B90AB7A275",
		publicKeySHA256:  "B78619E4FCEEEB86DEE3FEDB945ECA6DA61DAE312771EF8FA871951D391BD7B6",
		encapPublicKey:   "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",
		randomHex:        "2F1E2CA7BD72AF847CAC38CDEFC4D345909D7517543EDF32E2FC491BA05EB5C3",
		ciphertextSHA256: "50354AB14EE479ABEFA58BE0DCE589FCD8710DBBC38CFDDD9CCA2AC8CB3992DD",
		sharedSecretHex:  "5087E3B0C90BF601DD6501E071270EFF8683621E9F5D67A7A668E50C4F460A75",
	},
}

func mlkemHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func mlkemResultBytes(t *testing.T, result map[string]any, field string, size int) []byte {
	t.Helper()
	value, ok := result[field].(string)
	if !ok {
		t.Fatalf("missing string field %s", field)
	}
	decoded, err := decodeMLKEM(value, field, size)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestMLKEMNISTKnownAnswers(t *testing.T) {
	for _, vector := range mlkemACVP {
		t.Run(vector.parameterSet, func(t *testing.T) {
			publicSize, _, _ := mlkemSizes(vector.parameterSet)
			seed := mlkemHex(t, vector.seedHex)
			generated, err := handle(request{Command: "mlkemGenerate", ParameterSet: vector.parameterSet, Key: encoded(seed)})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(mlkemResultBytes(t, generated, "seed", 64), seed) {
				t.Fatal("seed changed")
			}
			publicKey := mlkemResultBytes(t, generated, "publicKey", publicSize)
			if got := fmt.Sprintf("%X", sha256.Sum256(publicKey)); got != vector.publicKeySHA256 {
				t.Fatalf("ACVP keyGen public key digest: %s", got)
			}

			encapPublic, err := base64.StdEncoding.DecodeString(vector.encapPublicKey)
			if err != nil {
				t.Fatal(err)
			}
			key, err := mlkemPublicKey(vector.parameterSet, encapPublic)
			if err != nil {
				t.Fatal(err)
			}
			var shared, ciphertext []byte
			switch key := key.(type) {
			case *mlkem.EncapsulationKey768:
				shared, ciphertext, err = mlkemtest.Encapsulate768(key, mlkemHex(t, vector.randomHex))
			case *mlkem.EncapsulationKey1024:
				shared, ciphertext, err = mlkemtest.Encapsulate1024(key, mlkemHex(t, vector.randomHex))
			default:
				t.Fatal("unexpected key type")
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%X", shared); got != vector.sharedSecretHex {
				t.Fatalf("ACVP encapsulation secret: %s", got)
			}
			if got := fmt.Sprintf("%X", sha256.Sum256(ciphertext)); got != vector.ciphertextSHA256 {
				t.Fatalf("ACVP encapsulation ciphertext digest: %s", got)
			}
		})
	}
}

func TestMLKEMProtocolAndImplicitRejection(t *testing.T) {
	for _, parameterSet := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		t.Run(parameterSet, func(t *testing.T) {
			publicSize, ciphertextSize, _ := mlkemSizes(parameterSet)
			generated, err := handle(request{Command: "mlkemGenerate", ParameterSet: parameterSet})
			if err != nil {
				t.Fatal(err)
			}
			second, err := handle(request{Command: "mlkemGenerate", ParameterSet: parameterSet})
			if err != nil {
				t.Fatal(err)
			}
			if generated["seed"] == second["seed"] {
				t.Fatal("key generation reused randomness")
			}
			seed := mlkemResultBytes(t, generated, "seed", 64)
			mlkemResultBytes(t, generated, "publicKey", publicSize)
			restored, err := handle(request{Command: "mlkemGenerate", ParameterSet: parameterSet, Key: generated["seed"].(string)})
			if err != nil || restored["publicKey"] != generated["publicKey"] {
				t.Fatalf("seed restore: %v", err)
			}
			encapsulate := request{Command: "mlkemEncapsulate", ParameterSet: parameterSet, PublicKey: generated["publicKey"].(string)}
			encapsulated, err := handle(encapsulate)
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := handle(encapsulate)
			if err != nil {
				t.Fatal(err)
			}
			if fresh["ciphertext"] == encapsulated["ciphertext"] {
				t.Fatal("encapsulation reused randomness")
			}
			ciphertext := mlkemResultBytes(t, encapsulated, "ciphertext", ciphertextSize)
			shared := mlkemResultBytes(t, encapsulated, "sharedSecret", 32)
			decapsulate := request{Command: "mlkemDecapsulate", ParameterSet: parameterSet, Key: encoded(seed), Ciphertext: encoded(ciphertext)}
			decapsulated, err := handle(decapsulate)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(mlkemResultBytes(t, decapsulated, "sharedSecret", 32), shared) {
				t.Fatal("shared secrets differ")
			}
			if len(decapsulated) != 2 || decapsulated["parameterSet"] != parameterSet {
				t.Fatal("decapsulation must not expose authentication flags or private key")
			}

			// FIPS 203 Algorithm 18: an invalid, correctly-sized ciphertext returns
			// J(z || c), not an authentication error. Compute J independently.
			ciphertext[0] ^= 1
			decapsulate.Ciphertext = encoded(ciphertext)
			rejected, err := handle(decapsulate)
			if err != nil {
				t.Fatalf("must use implicit rejection: %v", err)
			}
			replacement := mlkemResultBytes(t, rejected, "sharedSecret", 32)
			hash := sha3.NewSHAKE256()
			_, _ = hash.Write(seed[32:])
			_, _ = hash.Write(ciphertext)
			expected := make([]byte, 32)
			_, _ = hash.Read(expected)
			if bytes.Equal(replacement, shared) || !bytes.Equal(replacement, expected) {
				t.Fatal("implicit rejection must produce J(z || c)")
			}
		})
	}
}

func TestMLKEMInputValidation(t *testing.T) {
	for _, parameterSet := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		t.Run(parameterSet, func(t *testing.T) {
			publicSize, ciphertextSize, _ := mlkemSizes(parameterSet)
			validSeed := encoded(make([]byte, 64))
			nonCanonicalSeed := []byte(validSeed)
			nonCanonicalSeed[len(nonCanonicalSeed)-3] = 'B' // non-zero Base64 pad bits
			for _, size := range []int{0, 1, 63, 65, 2400, 3168} {
				t.Run(fmt.Sprintf("seed-length-%d", size), func(t *testing.T) {
					_, err := handle(request{Command: "mlkemDecapsulate", ParameterSet: parameterSet, Key: encoded(make([]byte, size)), Ciphertext: encoded(make([]byte, ciphertextSize))})
					if err == nil {
						t.Fatal("accepted wrong seed length")
					}
					if size != 0 { // Empty generate input intentionally means random generation.
						_, err = handle(request{Command: "mlkemGenerate", ParameterSet: parameterSet, Key: encoded(make([]byte, size))})
						if err == nil {
							t.Fatal("generate accepted wrong seed length")
						}
					}
				})
			}
			for _, value := range []string{strings.Repeat("!", len(validSeed)), string(nonCanonicalSeed), strings.TrimRight(validSeed, "="), "\n" + validSeed, validSeed[:4] + "\n" + validSeed[5:]} {
				if _, err := handle(request{Command: "mlkemGenerate", ParameterSet: parameterSet, Key: value}); err == nil {
					t.Fatal("accepted invalid/non-canonical seed Base64")
				}
			}
			for _, size := range []int{0, publicSize - 1, publicSize + 1} {
				if _, err := handle(request{Command: "mlkemEncapsulate", ParameterSet: parameterSet, PublicKey: encoded(make([]byte, size))}); err == nil {
					t.Fatal("accepted wrong public key length")
				}
			}
			invalidPublic := make([]byte, publicSize)
			invalidPublic[0], invalidPublic[1] = 1, 13 // coefficient 3329 = q, forbidden by modulus check
			if _, err := handle(request{Command: "mlkemEncapsulate", ParameterSet: parameterSet, PublicKey: encoded(invalidPublic)}); err == nil {
				t.Fatal("accepted non-canonical public key coefficient")
			}
			for _, size := range []int{0, ciphertextSize - 1, ciphertextSize + 1} {
				if _, err := handle(request{Command: "mlkemDecapsulate", ParameterSet: parameterSet, Key: validSeed, Ciphertext: encoded(make([]byte, size))}); err == nil {
					t.Fatal("accepted wrong ciphertext length")
				}
			}
			if _, err := handle(request{Command: "mlkemDecapsulate", ParameterSet: parameterSet, Key: validSeed, Ciphertext: strings.Repeat("!", base64.StdEncoding.EncodedLen(ciphertextSize))}); err == nil {
				t.Fatal("accepted malformed ciphertext Base64")
			}
		})
	}
	for _, parameterSet := range []string{"", "ML-KEM-512", "ml-kem-768", "ML-KEM-768 "} {
		for _, command := range []string{"mlkemGenerate", "mlkemEncapsulate", "mlkemDecapsulate"} {
			if _, err := handle(request{Command: command, ParameterSet: parameterSet}); err == nil {
				t.Fatalf("accepted unsupported parameter set %q", parameterSet)
			}
		}
	}
}

func TestMLKEMJSONFieldContract(t *testing.T) {
	var req request
	if err := json.Unmarshal([]byte(`{"command":"mlkemEncapsulate","parameterSet":"ML-KEM-768","publicKey":"AA=="}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.Command != "mlkemEncapsulate" || req.ParameterSet != "ML-KEM-768" || req.PublicKey != "AA==" {
		t.Fatal("JSON field contract mismatch")
	}
	if _, err := handle(req); err == nil {
		t.Fatal("dispatch must validate ML-KEM length")
	}
}
