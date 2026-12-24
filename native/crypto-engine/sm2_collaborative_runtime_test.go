package main

import (
	"bytes"
	"crypto/ecdsa"
	"math/big"
	"sync"
	"testing"

	"github.com/emmansun/gmsm/sm2"
)

func coFixture(t *testing.T) ([]byte, []byte, []byte, []byte) {
	t.Helper()
	a, err := coRandom()
	if err != nil {
		t.Fatal(err)
	}
	b, err := coRandom()
	if err != nil {
		t.Fatal(err)
	}
	p, err := coPublic(b)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := coAggregate(a, p)
	if err != nil {
		t.Fatal(err)
	}
	return a, b, p, pub
}
func TestCoRuntimeSigning(t *testing.T) {
	for i := 0; i < 32; i++ {
		a, b, p, pub := coFixture(t)
		msg, uid := []byte("真实两方协同签名"), []byte("1234567812345678")
		state, request, err := coBegin(a, p, msg, uid)
		if err != nil {
			t.Fatal(err)
		}
		response, err := coRespond(b, request)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := state.Finish(response)
		if err != nil {
			t.Fatal(err)
		}
		x, y, _ := coPoint(pub)
		key := &ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}
		if !sm2.VerifyASN1WithSM2(key, uid, msg, sig) {
			t.Fatal("independent standard verifier rejects")
		}
		if sm2.VerifyASN1WithSM2(key, uid, []byte("wrong"), sig) {
			t.Fatal("wrong message accepted")
		}
		if _, err = state.Finish(response); err == nil {
			t.Fatal("state reused")
		}
		if state.share != nil || state.nonce != nil {
			t.Fatal("secret state retained")
		}
		clear(a)
		clear(b)
	}
}
func TestCoRuntimeConfirmation(t *testing.T) {
	a, b, p, pub := coFixture(t)
	state, request, err := coBegin(a, p, []byte("confirm"), []byte("id"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Cancel()
	for _, c := range []struct {
		message string
		accept  bool
	}{{"wrong", true}, {"confirm", false}} {
		if _, err := coRespondConfirmed(b, pub, []byte(c.message), []byte("id"), request, c.accept); err == nil {
			t.Fatal("unconfirmed message accepted")
		}
	}
	response, err := coRespondConfirmed(b, pub, []byte("confirm"), []byte("id"), request, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = state.Finish(response); err != nil {
		t.Fatal(err)
	}
}
func TestCoRuntimeInvalidAndConsumed(t *testing.T) {
	a, b, p, _ := coFixture(t)
	for _, share := range [][]byte{nil, make([]byte, 32), sm2.P256().Params().N.FillBytes(make([]byte, 32))} {
		if _, err := coPublic(share); err == nil {
			t.Fatal("invalid scalar")
		}
	}
	if _, err := coAggregate(a, make([]byte, 65)); err == nil {
		t.Fatal("invalid point")
	}
	inv := new(big.Int).ModInverse(new(big.Int).SetBytes(a), sm2.P256().Params().N)
	inversePub, _ := coPublic(inv.FillBytes(make([]byte, 32)))
	if _, err := coAggregate(a, inversePub); err == nil {
		t.Fatal("infinity aggregate")
	}
	state, request, err := coBegin(a, p, []byte("m"), nil)
	if err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), a...)
	response, err := coRespond(b, request)
	if err != nil {
		t.Fatal(err)
	}
	response.R[0] ^= 1
	if _, err = state.Finish(response); err == nil {
		t.Fatal("tampered response")
	}
	if !state.used || state.nonce != nil || !bytes.Equal(a, before) {
		t.Fatal("failed state not consumed or input modified")
	}
	state, request, err = coBegin(a, p, []byte("m"), nil)
	if err != nil {
		t.Fatal(err)
	}
	state.Cancel()
	response, err = coRespond(b, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = state.Finish(response); err == nil {
		t.Fatal("cancel ignored")
	}
}
func TestCoRuntimeConcurrentConsumption(t *testing.T) {
	a, b, p, _ := coFixture(t)
	state, request, err := coBegin(a, p, []byte("m"), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := coRespond(b, request)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := state.Finish(response); results <- err == nil }()
	}
	wg.Wait()
	close(results)
	passed := 0
	for ok := range results {
		if ok {
			passed++
		}
	}
	if passed != 1 {
		t.Fatalf("successful consumption count %d", passed)
	}
}
