package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"testing"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/sm9"
)

// The cryptographic values are transcribed from GB/T 47471-2026 B.1,
// printed pp. 16-18 (physical PDF pp. 20-22). The surrounding DER is
// assembled independently of createSM9Signed2026; no private key or local
// signing operation is used. Parameter publication/trust is not asserted.
func TestSTD03PublishedSM9SignedContainer(t *testing.T) {
	h := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	marshal := func(v any) []byte {
		b, e := asn1.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	point := h("0420ece4de727542988e362122b853fc0c5d291297b9c9529bfb1c1e06a1400bce1b8bab2f76adf258c385132439ceb15822fe5b49e691a91af819e83d1dd3ead538eef52565b5a8227bd0e8d60efcc06f7b5887c7fb03606921018a7b13b830dca904747543f236a64275bf1f2c3c8d4fb442841e8cb8d7885db53cfe9918fdea")
	pub, err := sm9.UnmarshalSignMasterPublicKeyASN1(marshal(asn1.BitString{Bytes: point, BitLength: 8 * len(point)}))
	if err != nil {
		t.Fatal(err)
	}
	// Identifier shown in B.1 includes INTEGER 0 and serial [0], rather
	// than the omitted default-version Identifier produced by our creator.
	id := marshal(struct {
		Version int
		Type    asn1.ObjectIdentifier
		Alias   string `asn1:"utf8"`
		Data    []byte
		Serial  asn1.RawValue
		Start   time.Time `asn1:"generalized"`
		End     asn1.RawValue
	}{0, asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302}, "SM9", []byte("alice@example.com"),
		asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: marshal(1000000)},
		time.Date(2025, 6, 5, 5, 52, 32, 0, time.UTC),
		asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: []byte("\x18\x0f20260610055232Z")}})
	s := h("0445a84f20da4f655c0b60e7d2a47ee63fcf9c959a95814a82bee10997ab6054a37adc10056922abdfb162b6b8fe7b387d5583ea4290527e94dd41c950144e9061")
	sig := sm9Signature2026{h("1db43bb0ec8716930e993e0e83143ada67846d4a1e0af7152ebfb00937334c47"), asn1.BitString{Bytes: s, BitLength: 520}}
	body := marshal(struct {
		Version int
		Digests []pkix.AlgorithmIdentifier `asn1:"set"`
		Content sm9Encap2026
		Signers []sm9Signer2026 `asn1:"set"`
	}{2, []pkix.AlgorithmIdentifier{{Algorithm: sm9DigestOID2026}},
		sm9Encap2026{Type: sm9DataOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: marshal([]byte("Hello World!"))}},
		[]sm9Signer2026{{Version: 2, Identifier: asn1.RawValue{FullBytes: id}, Digest: pkix.AlgorithmIdentifier{Algorithm: sm9DigestOID2026}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: sm9SignatureOID2026}, Signature: sig}}})
	der := marshal(auth2026Wrapper{sm9SignedOID2026, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: body}})
	if n, e := verifySM9Signed2026(der, nil, pub); e != nil || n != 1 {
		t.Fatalf("published full-container signature: %d %v", n, e)
	}
	var outer asn1.RawValue
	if _, e := asn1.Unmarshal(der, &outer); e != nil {
		t.Fatal(e)
	}
	outer.FullBytes = nil
	outer.Bytes = append(append([]byte{}, outer.Bytes...), []byte{5, 0}...)
	if result, e := parseSM9Signed2026(marshal(outer), nil); e == nil || result != nil {
		t.Fatal("ContentInfo accepted extra NULL")
	}
	if result, e := parseSM9Signed2026(append(append([]byte{}, der...), 5, 0), nil); e == nil || result != nil {
		t.Fatal("ContentInfo accepted trailing value")
	}
	bad := bytes.Replace(der, []byte("Hello World!"), []byte("Hello World?"), 1)
	if _, e := verifySM9Signed2026(bad, nil, pub); e == nil {
		t.Fatal("published signature accepted modified embedded content")
	}
}

func TestSTD03SM9EnvelopeRequestObservation(t *testing.T) {
	master, e := sm9.GenerateEncryptMasterKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	uid := []byte("TEST_ONLY STD03 request-local recipient")
	user, e := master.GenerateUserKey(uid, 3)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := master.PublicKey().MarshalASN1()
	if e != nil {
		t.Fatal(e)
	}
	priv, e := user.MarshalASN1()
	if e != nil {
		t.Fatal(e)
	}
	// Also cover the ordinary production decrypt path with a standard
	// independent user-private-key BIT STRING (no embedded master public).
	raw, e := sm9.EncryptASN1(rand.Reader, master.PublicKey(), uid, 3, []byte("PUBLIC TEST ONLY parsed-private"), nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, learning := range []bool{false, true} {
		opened, e := handle(request{Command: "sm9Decrypt", UserPrivate: encoded(priv), Identity: encoded(uid), Ciphertext: encoded(raw), LearningTrace: learning})
		if e != nil || opened["plaintext"] != encoded([]byte("PUBLIC TEST ONLY parsed-private")) {
			t.Fatalf("parsed-private ordinary decrypt learning=%v: %v", learning, e)
		}
	}
	for _, mode := range []string{"CBC", "GCM", "CCM"} {
		t.Run(mode, func(t *testing.T) {
			sealed, e := handle(request{Command: "sm9Encrypt", ParameterSet: "sm9-envelope-" + mode, MasterPublic: encoded(pub), Identity: encoded(uid), Input: encoded([]byte("TEST_ONLY exact container operation")), inputPresent: true, LearningTrace: true})
			if e != nil {
				t.Fatal(e)
			}
			steps, ok := sealed["learningSteps"].([]observer.Step)
			if !ok || len(steps) == 0 {
				t.Fatal("SM9 wrap not observed in the actual envelope command")
			}
			opened, e := handle(request{Command: "sm9Decrypt", ParameterSet: "sm9-envelope-" + mode, UserPrivate: encoded(priv), Identity: encoded(uid), Ciphertext: sealed["ciphertext"].(string), LearningTrace: true})
			if e != nil || opened["plaintext"] != encoded([]byte("TEST_ONLY exact container operation")) {
				t.Fatalf("open %v", e)
			}
			steps, ok = opened["learningSteps"].([]observer.Step)
			if !ok || len(steps) == 0 {
				t.Fatal("SM9 unwrap not observed in the actual envelope command")
			}
			if opened["authenticated"] != (mode != "CBC") {
				t.Fatal("CBC was reported as authenticated")
			}
			failed, e := handle(request{Command: "sm9Decrypt", ParameterSet: "sm9-envelope-" + mode, UserPrivate: encoded(priv), Identity: encoded([]byte("wrong")), Ciphertext: sealed["ciphertext"].(string), LearningTrace: true})
			if e == nil || failed != nil {
				t.Fatal("failed envelope returned a result or secret trace")
			}
		})
	}
}

func TestSTD03JSONInputBoundary(t *testing.T) {
	key := encoded([]byte("0123456789abcdef"))
	r, e := invokeInputContract(t, map[string]any{"command": "standardContainer2026", "parameterSet": "SM2", "purpose": "encrypted-create", "input": "", "key": key, "context": "CBC"})
	if e != nil || r["ciphertext"] == nil {
		t.Fatal("explicit JSON empty message failed", e)
	}
	for _, payload := range []map[string]any{
		{"command": "standardContainer2026", "parameterSet": "SM2", "purpose": "encrypted-create", "key": key},
		{"command": "standardContainer2026", "parameterSet": "SM2", "purpose": "encrypted-create", "input": "", "key": "\n"},
		{"command": "standardContainer2026", "parameterSet": "SM9", "purpose": "signed-envelope-create", "input": "", "identity": encoded([]byte("test")), "peerIdentity": encoded([]byte("other")), "masterPublic": "\n"},
		{"command": "standardContainer2026", "parameterSet": "SM2", "purpose": "encrypted-create", "input": "", "key": key, "containerVersion": "1"},
		{"command": "standardContainer2026", "parameterSet": "sm2", "purpose": "encrypted-create", "input": "", "key": key},
		{"command": "standardContainer2026", "parameterSet": "SM2", "purpose": "encrypted-typo", "input": "", "key": key},
	} {
		if result, e := invokeInputContract(t, payload); e == nil || result != nil {
			t.Fatal("invalid JSON contract returned result", payload)
		}
	}
}
