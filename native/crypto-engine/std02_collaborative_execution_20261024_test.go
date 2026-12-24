package main

// These exercise the actual local two-role implementation. They do not invent
// wire fields or claim the unavailable formal GM/T0144/0145 ASN.1/state codes.
import (
	"bytes"
	"crypto/ecdsa"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func TestSTD02SessionNonceAndInterleaving(t *testing.T) {
	a, b, p, _ := coFixture(t)
	message, identity := []byte("PUBLIC TEST ONLY interleaved sessions"), []byte("1234567812345678")
	seen := make(map[string]bool)
	for i := 0; i < 32; i++ {
		s, q, e := coBegin(a, p, message, identity)
		if e != nil {
			t.Fatal(e)
		}
		if seen[string(q.Q1)] || bytes.Equal(s.nonce, make([]byte, 32)) {
			t.Fatal("nonce or actual ephemeral public value reused")
		}
		seen[string(q.Q1)] = true
		s.Cancel()
		if !s.used || s.share != nil || s.nonce != nil {
			t.Fatal("cancel retained signing secrets")
		}
	}
	aState, aRequest, e := coBegin(a, p, message, identity)
	if e != nil {
		t.Fatal(e)
	}
	defer aState.Cancel()
	bState, bRequest, e := coBegin(a, p, message, identity)
	if e != nil {
		t.Fatal(e)
	}
	defer bState.Cancel()
	aResponse, e := coRespond(b, aRequest)
	if e != nil {
		t.Fatal(e)
	}
	bResponse, e := coRespond(b, bRequest)
	if e != nil {
		t.Fatal(e)
	}
	if sig, e := aState.Finish(bResponse); e == nil || sig != nil {
		t.Fatal("response from another same-key/same-message session accepted")
	}
	if sig, e := bState.Finish(aResponse); e == nil || sig != nil {
		t.Fatal("swapped signing transcript accepted")
	}
	for _, s := range []*coSignState{aState, bState} {
		if !s.used || s.share != nil || s.nonce != nil {
			t.Fatal("failed session not consumed")
		}
		if _, e := s.Finish(aResponse); e == nil {
			t.Fatal("failed session reused its nonce")
		}
	}
}

func TestSTD02InputSnapshotAndOpenSSL(t *testing.T) {
	a, b, p, public := coFixture(t)
	original := []byte("PUBLIC TEST ONLY immutable signing input")
	identity := []byte("1234567812345678")
	message, uid := append([]byte{}, original...), append([]byte{}, identity...)
	state, request, e := coBegin(a, p, message, uid)
	if e != nil {
		t.Fatal(e)
	}
	defer state.Cancel()
	clear(a)
	clear(p)
	clear(message)
	clear(uid)
	response, e := coRespond(b, request)
	if e != nil {
		t.Fatal(e)
	}
	signature, e := state.Finish(response)
	if e != nil {
		t.Fatal(e)
	}
	x, y, _ := coPoint(public)
	key := &ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}
	if !sm2.VerifyASN1WithSM2(key, identity, original, signature) {
		t.Fatal("caller mutation changed signed snapshot")
	}
	dir := t.TempDir()
	pub, e := smx509.MarshalPKIXPublicKey(key)
	if e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string][]byte{"public.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), "message.bin": original, "sig.der": signature} {
		if e = os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	cmd := exec.Command(std03OpenSSL(t), "pkeyutl", "-verify", "-pubin", "-inkey", filepath.Join(dir, "public.pem"), "-rawin", "-digest", "sm3", "-pkeyopt", "distid:1234567812345678", "-in", filepath.Join(dir, "message.bin"), "-sigfile", filepath.Join(dir, "sig.der"))
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("independent OpenSSL verification of actual cooperative signature: %v %s", e, out)
	}
}

func TestSTD02BlindCrossSessionAndFailureConsumption(t *testing.T) {
	a, b, p, _ := coFixture(t)
	peerA, qA, e := coBlindStart(b)
	if e != nil {
		t.Fatal(e)
	}
	defer peerA.Cancel()
	peerB, qB, e := coBlindStart(b)
	if e != nil {
		t.Fatal(e)
	}
	defer peerB.Cancel()
	if bytes.Equal(qA, qB) {
		t.Fatal("blind collaborator reused ephemeral point")
	}
	clientA, rA, e := coBlindBegin(a, p, qA, []byte("same"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer clientA.Cancel()
	clientB, rB, e := coBlindBegin(a, p, qB, []byte("same"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer clientB.Cancel()
	sA, e := peerA.Respond(rA)
	if e != nil {
		t.Fatal(e)
	}
	sB, e := peerB.Respond(rB)
	if e != nil {
		t.Fatal(e)
	}
	if sig, e := clientA.Finish(sB); e == nil || sig != nil {
		t.Fatal("blind response from different transcript accepted")
	}
	if sig, e := clientB.Finish(sA); e == nil || sig != nil {
		t.Fatal("swapped blind response accepted")
	}
	for _, s := range []*coSignState{clientA.signer, clientB.signer} {
		if !s.used || s.share != nil || s.nonce != nil {
			t.Fatal("blind failed state retained nonce")
		}
	}
	if _, e = peerA.Respond(rA); e == nil {
		t.Fatal("blind peer responded twice")
	}
}

func TestSTD02ConcurrentAtMostOneConsumption(t *testing.T) {
	a, b, p, _ := coFixture(t)
	s, q, e := coBegin(a, p, []byte("PUBLIC TEST ONLY concurrent"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Cancel()
	response, e := coRespond(b, q)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan bool, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); sig, e := s.Finish(response); results <- e == nil && len(sig) > 0 }()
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
		t.Fatalf("successful one-time state consumption=%d", count)
	}
	if s.share != nil || s.nonce != nil {
		t.Fatal("completed session retained secret state")
	}
}
