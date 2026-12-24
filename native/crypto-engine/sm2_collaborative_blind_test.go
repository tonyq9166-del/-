package main

import (
	"crypto/ecdsa"
	"math/big"
	"sync"
	"testing"

	"github.com/emmansun/gmsm/sm2"
)

func TestCoBlindSigning(t *testing.T) {
	for i := 0; i < 32; i++ {
		a, b, p, pub := coFixture(t)
		peer, q2, err := coBlindStart(b)
		if err != nil {
			t.Fatal(err)
		}
		client, r1, err := coBlindBegin(a, p, q2, []byte("盲签名消息"), []byte("id"))
		if err != nil {
			t.Fatal(err)
		}
		if len(r1) != 32 {
			t.Fatal("unexpected request shape")
		}
		s2, err := peer.Respond(r1)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := client.Finish(s2)
		if err != nil {
			t.Fatal(err)
		}
		x, y, _ := coPoint(pub)
		key := &ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}
		if !sm2.VerifyASN1WithSM2(key, []byte("id"), []byte("盲签名消息"), sig) {
			t.Fatal("SM2 verification failed")
		}
		if sm2.VerifyASN1WithSM2(key, []byte("wrong"), []byte("盲签名消息"), sig) {
			t.Fatal("wrong identity")
		}
		if _, err = peer.Respond(r1); err == nil {
			t.Fatal("peer reused")
		}
		if _, err = client.Finish(s2); err == nil {
			t.Fatal("client reused")
		}
		if peer.nonce != nil || client.signer.nonce != nil {
			t.Fatal("nonce retained")
		}
	}
}
func TestCoBlindRejectAndCancel(t *testing.T) {
	a, b, p, _ := coFixture(t)
	if _, _, err := coBlindBegin(a, p, make([]byte, 65), nil, nil); err == nil {
		t.Fatal("bad point")
	}
	for _, mode := range []string{"response", "peer-cancel", "client-cancel", "invalid-request"} {
		peer, q2, _ := coBlindStart(b)
		client, r1, err := coBlindBegin(a, p, q2, []byte("m"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if mode == "peer-cancel" {
			peer.Cancel()
		}
		if mode == "invalid-request" {
			r1 = make([]byte, 32)
		}
		s2, err := peer.Respond(r1)
		if mode == "peer-cancel" || mode == "invalid-request" {
			if err == nil {
				t.Fatal(mode)
			}
			client.Cancel()
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if mode == "response" {
			s2[0] ^= 1
		} else {
			client.Cancel()
		}
		if _, err = client.Finish(s2); err == nil {
			t.Fatal(mode)
		}
		if client.signer.nonce != nil {
			t.Fatal("failed nonce retained")
		}
	}
}
func TestCoBlindPeerZeroIntermediate(t *testing.T) {
	_, b, _, _ := coFixture(t)
	peer, _, _ := coBlindStart(b)
	r1 := new(big.Int).Sub(sm2.P256().Params().N, new(big.Int).SetBytes(peer.nonce))
	value, err := peer.Respond(r1.FillBytes(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if new(big.Int).SetBytes(value).Sign() != 0 {
		t.Fatal("zero intermediate lost")
	}
}
func TestCoBlindPeerConcurrentConsumption(t *testing.T) {
	a, b, p, _ := coFixture(t)
	peer, q2, _ := coBlindStart(b)
	client, r1, err := coBlindBegin(a, p, q2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Cancel()
	results := make(chan bool, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := peer.Respond(r1); results <- err == nil }()
	}
	wg.Wait()
	close(results)
	count := 0
	for ok := range results {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatal("concurrent replay accepted")
	}
}
