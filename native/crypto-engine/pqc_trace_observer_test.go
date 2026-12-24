package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"github.com/emmansun/gmsm/mldsa"
	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/slhdsa"
	"strings"
	"sync"
	"testing"
)

func TestPQCMLDSAObservedPureEmptyAndIsolation(t *testing.T) {
	type pair struct {
		name     string
		plain    func([]byte) (crypto.Signer, error)
		observed func([]byte, observer.Observer) (crypto.Signer, error)
	}
	cases := []pair{
		{"44", func(b []byte) (crypto.Signer, error) { return mldsa.NewKey44(b) }, func(b []byte, o observer.Observer) (crypto.Signer, error) { return mldsa.NewKey44WithObserver(b, o) }},
		{"65", func(b []byte) (crypto.Signer, error) { return mldsa.NewKey65(b) }, func(b []byte, o observer.Observer) (crypto.Signer, error) { return mldsa.NewKey65WithObserver(b, o) }},
		{"87", func(b []byte) (crypto.Signer, error) { return mldsa.NewKey87(b) }, func(b []byte, o observer.Observer) (crypto.Signer, error) { return mldsa.NewKey87WithObserver(b, o) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			seed := bytes.Repeat([]byte{73}, 32)
			plain, err := c.plain(seed)
			if err != nil {
				t.Fatal(err)
			}
			var steps []observer.Step
			key, err := c.observed(seed, func(s observer.Step) { steps = append(steps, s) })
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(key.(interface{ Bytes() []byte }).Bytes(), plain.(interface{ Bytes() []byte }).Bytes()) {
				t.Fatal("observed key changed")
			}
			for _, message := range [][]byte{nil, {}, []byte("TEST_ONLY full message")} {
				ctx := []byte("TEST_ONLY context")
				sig, err := key.Sign(bytes.NewReader(make([]byte, 32)), message, &mldsa.Options{Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				base, err := plain.Sign(bytes.NewReader(make([]byte, 32)), message, &mldsa.Options{Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(sig, base) {
					t.Fatal("observed actual NTT path changed signature")
				}
				if !verifyPQCMessage(key.Public(), message, sig, ctx) {
					t.Fatal("actual empty/full message did not verify")
				}
				if verifyPQCMessage(key.Public(), append(append([]byte{}, message...), 0), sig, ctx) {
					t.Fatal("empty was treated as zero byte")
				}
				if verifyPQCMessage(key.Public(), message, sig, []byte("wrong")) {
					t.Fatal("wrong context verified")
				}
			}
			for _, required := range []string{"种子展开", "实际采样 s1", "蝶形层", "消息代表", "候选", "挑战比对"} {
				found := false
				for _, s := range steps {
					if strings.Contains(s.Title, required) {
						found = true
					}
				}
				if !found {
					t.Fatal("missing actual hook " + required)
				}
			}
			if len(steps) > 400 {
				t.Fatalf("unbounded sample: %d", len(steps))
			}
		})
	}
	// Fresh requests cannot receive another key's callback; no global hook.
	var wg sync.WaitGroup
	for _, tag := range []byte{7, 9} {
		wg.Add(1)
		go func(tag byte) {
			defer wg.Done()
			_, err := mldsa.NewKey44WithObserver(bytes.Repeat([]byte{tag}, 32), func(s observer.Step) {
				if strings.Contains(s.Title, "种子展开") {
					got, _ := hex.DecodeString(s.Values[0].Hex)
					if !bytes.Equal(got, bytes.Repeat([]byte{tag}, 32)) {
						t.Error("cross-request trace")
					}
				}
			})
			if err != nil {
				t.Error(err)
			}
		}(tag)
	}
	wg.Wait()
	// A throwing viewer cannot alter a cryptographic result.
	key, err := mldsa.NewKey44WithObserver(bytes.Repeat([]byte{1}, 32), func(observer.Step) { panic("TEST_ONLY viewer") })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = key.Sign(bytes.NewReader(make([]byte, 32)), nil, &mldsa.Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestPQCSLHDSAObservedPureEmptyAndHashNode(t *testing.T) {
	for _, name := range []string{"SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"} {
		t.Run(name, func(t *testing.T) {
			p, ok := slhdsa.GetParameterSet(name)
			if !ok {
				t.Fatal("parameter set")
			}
			entropy := bytes.Repeat([]byte{17}, 48)
			var steps []observer.Step
			key, err := p.GenerateKeyWithObserver(bytes.NewReader(entropy), func(s observer.Step) { steps = append(steps, s) })
			if err != nil {
				t.Fatal(err)
			}
			plain, err := p.GenerateKey(bytes.NewReader(entropy))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(key.Bytes(), plain.Bytes()) {
				t.Fatal("observed key changed")
			}
			// Independently compute the actual first tree H using Go stdlib SHA2/SHAKE,
			// rather than trusting an internal round trip or copying a recorded result.
			checked := false
			for _, s := range steps {
				if !strings.Contains(s.Title, "父节点") {
					continue
				}
				if len(s.Values) != 4 {
					t.Fatal("node input/output snapshot")
				}
				get := func(i int) []byte {
					b, e := hex.DecodeString(s.Values[i].Hex)
					if e != nil {
						t.Fatal(e)
					}
					return b
				}
				address, left, right, out := get(0), get(1), get(2), get(3)
				input := append([]byte{}, entropy[32:48]...)
				var expected []byte
				if strings.Contains(name, "SHA2") {
					input = append(input, make([]byte, 48)...)
					input = append(input, address...)
					input = append(input, left...)
					input = append(input, right...)
					sum := sha256.Sum256(input)
					expected = sum[:16]
				} else {
					input = append(input, address...)
					input = append(input, left...)
					input = append(input, right...)
					h := sha3.NewSHAKE256()
					h.Write(input)
					expected = make([]byte, 16)
					h.Read(expected)
				}
				if !bytes.Equal(out, expected) {
					t.Fatal("actual node does not match independent H")
				}
				checked = true
				break
			}
			if !checked {
				t.Fatal("missing tree input/output hook")
			}
			for _, message := range [][]byte{nil, {}, []byte("TEST_ONLY full message")} {
				ctx := []byte("TEST_ONLY context")
				sig, err := key.Sign(nil, message, &slhdsa.Options{Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				base, err := plain.Sign(nil, message, &slhdsa.Options{Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(sig, base) {
					t.Fatal("observed signature changed")
				}
				if !verifyPQCMessage(key.Public(), message, sig, ctx) {
					t.Fatal("empty/full verification")
				}
				if verifyPQCMessage(key.Public(), append(append([]byte{}, message...), 0), sig, ctx) {
					t.Fatal("empty treated as zero")
				}
				if verifyPQCMessage(key.Public(), message, sig, []byte("wrong")) {
					t.Fatal("wrong context verified")
				}
			}
			for _, required := range []string{"密钥种子", "公钥根", "消息随机化", "H_msg", "FORS公钥", "最终根比对"} {
				found := false
				for _, s := range steps {
					if strings.Contains(s.Title, required) {
						found = true
					}
				}
				if !found {
					t.Fatal("missing actual hook " + required)
				}
			}
			if len(steps) > 100 {
				t.Fatalf("unbounded sampling: %d", len(steps))
			}
		})
	}
}
