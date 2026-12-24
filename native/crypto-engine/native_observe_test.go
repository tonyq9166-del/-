package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/zuc"
	"math/big"
	observed "offline-crypto-tool/crypto-engine/internal/observedmlkem"
	"strings"
	"sync"
	"testing"
)

type constantReader byte

func (r constantReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}
func traceValue(t *testing.T, s observer.Step, label string) []byte {
	t.Helper()
	for _, v := range s.Values {
		if v.Label == label {
			b, e := hex.DecodeString(v.Hex)
			if e != nil {
				t.Fatal(e)
			}
			return b
		}
	}
	t.Fatalf("missing %s in %s", label, s.Title)
	return nil
}
func TestNativeTraceZUCActualFastParityAndPublishedOutput(t *testing.T) {
	for _, size := range []int{16, 32} {
		for _, n := range []int{0, 1, 7, 127, 128, 129, 1025} {
			key := bytes.Repeat([]byte{0x73}, size)
			ivSize := 16
			if size == 32 {
				ivSize = 23
			}
			iv := bytes.Repeat([]byte{0x18}, ivSize)
			input := bytes.Repeat([]byte{0x9a}, n)
			var steps []observer.Step
			slow, e := zuc.NewCipherWithObserver(key, iv, func(s observer.Step) { steps = append(steps, s) })
			if e != nil {
				t.Fatal(e)
			}
			fast, e := zuc.NewCipher(key, iv)
			if e != nil {
				t.Fatal(e)
			}
			a, b := make([]byte, n), make([]byte, n)
			slow.XORKeyStream(a, input)
			fast.XORKeyStream(b, input)
			if !bytes.Equal(a, b) {
				t.Fatalf("ZUC%d %d bytes", size*8, n)
			}
			if len(steps) < 67 || len(steps) > 131 {
				t.Fatal(len(steps))
			}
		}
	}
	var steps []observer.Step
	c, e := zuc.NewCipherWithObserver(make([]byte, 16), make([]byte, 16), func(s observer.Step) { steps = append(steps, s) })
	if e != nil {
		t.Fatal(e)
	}
	out := make([]byte, 8)
	c.XORKeyStream(out, out)
	// ETSI/SAGE Document 3 v1.1 test set1, GSMA published ZUC stream words.
	if hex.EncodeToString(out) != "27bede74018082da" {
		t.Fatalf("public ZUC vector: %x", out)
	}
	if got := traceValue(t, steps[2], "W / u / Z"); hex.EncodeToString(got[:4]) != "008f9a00" {
		t.Fatalf("actual first init W: %x", got)
	}
	for _, size := range []int{16, 32} {
		for _, tag := range []int{4, 8, 16} {
			if size == 16 && tag != 4 {
				continue
			}
			key := bytes.Repeat([]byte{0x35}, size)
			ivSize := 16
			if size == 32 {
				ivSize = 23
			}
			iv := bytes.Repeat([]byte{0x29}, ivSize)
			var a, b zuc.EIA
			var err error
			if size == 16 {
				a, err = zuc.NewHashWithObserver(key, iv, func(observer.Step) { panic("TEST_ONLY observer") })
				if err == nil {
					b, err = zuc.NewHash(key, iv)
				}
			} else {
				a, err = zuc.NewHash256WithObserver(key, iv, tag, func(observer.Step) { panic("TEST_ONLY observer") })
				if err == nil {
					b, err = zuc.NewHash256(key, iv, tag)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			msg := bytes.Repeat([]byte{0x91}, 1025)
			a.Write(msg)
			b.Write(msg)
			if !bytes.Equal(a.Sum(nil), b.Sum(nil)) {
				t.Fatalf("MAC %d/%d", size, tag)
			}
		}
	}
}
func TestNativeTraceSM9ActualH1SignWrapAndAgreement(t *testing.T) {
	var steps []observer.Step
	observe := func(s observer.Step) { steps = append(steps, s) }
	plain, e := sm9.GenerateSignMasterKey(constantReader(0x28))
	if e != nil {
		t.Fatal(e)
	}
	master := plain.WithObserver(observe)
	id := []byte("Alice")
	user, e := master.GenerateUserKey(id, 1)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, s := range steps {
		if s.Title != "SM9 实际H1/H2展开与约简" {
			continue
		}
		found = true
		z := append(append([]byte{}, id...), 1)
		var ha []byte
		for ct := byte(1); ct <= 2; ct++ {
			h := sm3.New()
			h.Write([]byte{1})
			h.Write(z)
			h.Write([]byte{0, 0, 0, ct})
			ha = append(ha, h.Sum(nil)...)
		}
		order, _ := new(big.Int).SetString("b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25", 16)
		order.Sub(order, big.NewInt(1))
		h := new(big.Int).SetBytes(ha[:40])
		h.Mod(h, order)
		h.Add(h, big.NewInt(1))
		if !bytes.Equal(traceValue(t, s, "实际H"), h.FillBytes(make([]byte, 32))) {
			t.Fatal("independent integer H1 reduction")
		}
	}
	if !found {
		t.Fatal("no actual H1")
	}
	quietUser, e := plain.GenerateUserKey(id, 1)
	if e != nil {
		t.Fatal(e)
	}
	msg := []byte("TEST_ONLY actual native trace")
	sig, e := sm9.SignASN1(constantReader(0x33), user, msg)
	if e != nil {
		t.Fatal(e)
	}
	quiet, e := sm9.SignASN1(constantReader(0x33), quietUser, msg)
	if e != nil || !bytes.Equal(sig, quiet) {
		t.Fatal("observed SM9 signature changes entropy/output", e)
	}
	if !sm9.VerifyASN1(plain.PublicKey().WithObserver(observe), id, 1, msg, sig) {
		t.Fatal("verify")
	}
	if sm9.VerifyASN1(plain.PublicKey().WithObserver(observe), id, 1, []byte("changed"), sig) {
		t.Fatal("bad verify")
	}
	enc, e := sm9.GenerateEncryptMasterKey(constantReader(0x44))
	if e != nil {
		t.Fatal(e)
	}
	encPub := enc.PublicKey().WithObserver(observe)
	eu, e := enc.WithObserver(observe).GenerateUserKey(id, 3)
	if e != nil {
		t.Fatal(e)
	}
	key, capsule, e := sm9.WrapKey(constantReader(0x22), encPub, id, 3, 32)
	if e != nil {
		t.Fatal(e)
	}
	actual, e := sm9.UnwrapKey(eu, id, capsule, 32)
	if e != nil || !bytes.Equal(key, actual) {
		t.Fatal(e)
	}
	cipher, e := sm9.EncryptASN1(constantReader(0x22), encPub, id, 3, msg, sm9.DefaultEncrypterOpts)
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := sm9.DecryptASN1(eu, id, cipher)
	if e != nil || !bytes.Equal(decoded, msg) {
		t.Fatal(e)
	}
	alice, e := enc.WithObserver(observe).GenerateUserKey([]byte("Alice"), 2)
	if e != nil {
		t.Fatal(e)
	}
	bob, e := enc.WithObserver(observe).GenerateUserKey([]byte("Bob"), 2)
	if e != nil {
		t.Fatal(e)
	}
	a := alice.NewKeyExchange([]byte("Alice"), []byte("Bob"), 32, true)
	b := bob.NewKeyExchange([]byte("Bob"), []byte("Alice"), 32, true)
	defer a.Destroy()
	defer b.Destroy()
	ra, e := a.InitKeyExchange(constantReader(0x11), 2)
	if e != nil {
		t.Fatal(e)
	}
	rb, sb, e := b.RespondKeyExchange(constantReader(0x19), 2, ra)
	if e != nil {
		t.Fatal(e)
	}
	ka, sa, e := a.ConfirmResponder(rb, sb)
	if e != nil {
		t.Fatal(e)
	}
	kb, e := b.ConfirmInitiator(sa)
	if e != nil || !bytes.Equal(ka, kb) {
		t.Fatal(e)
	}
	titles := []string{}
	for _, s := range steps {
		titles = append(titles, s.Title)
	}
	for _, want := range []string{"SM9 签名实际随机数与指数结果", "SM9 签名实际标量l", "SM9 实际基础配对与指数", "SM9 封装实际配对指数与KDF", "SM9 解封装实际配对与KDF", "SM9 协商实际g1/g2/g3与派生密钥"} {
		if !strings.Contains(strings.Join(titles, "\n"), want) {
			t.Fatal("missing", want)
		}
	}
}
func TestNativeTraceMLKEMObservedExactNISTAndGoReference(t *testing.T) {
	for _, v := range mlkemACVP {
		t.Run(v.parameterSet, func(t *testing.T) {
			seed := mlkemHex(t, v.seedHex)
			var steps []observer.Step
			o := func(s observer.Step) { steps = append(steps, s) }
			pub := mlkemHex(t, "")
			var k, c []byte
			rnd := (*[32]byte)(mlkemHex(t, v.randomHex))
			inputPub, _ := decode(v.encapPublicKey, "public")
			if v.parameterSet == "ML-KEM-768" {
				dk, e := observed.NewDecapsulationKey768WithObserver(seed, o)
				if e != nil {
					t.Fatal(e)
				}
				pub = dk.EncapsulationKey().Bytes()
				standard, e := mlkem.NewDecapsulationKey768(seed)
				if e != nil || !bytes.Equal(pub, standard.Encapsulator().Bytes()) {
					t.Fatal("keyGen parity", e)
				}
				ek, e := observed.NewEncapsulationKey768WithObserver(inputPub, o)
				if e != nil {
					t.Fatal(e)
				}
				k, c = ek.EncapsulateInternal(rnd)
				stdPub, e := mlkem.NewEncapsulationKey768(inputPub)
				if e != nil {
					t.Fatal(e)
				}
				sk, sc, e := mlkemtest.Encapsulate768(stdPub, rnd[:])
				if e != nil || !bytes.Equal(k, sk) || !bytes.Equal(c, sc) {
					t.Fatal("encap exact", e)
				}
				for _, bad := range []bool{false, true} {
					ct := append([]byte{}, sc...)
					if bad {
						ct[0] ^= 1
					}
					got, e := dk.Decapsulate(ct)
					want, e2 := standard.Decapsulate(ct)
					if e != nil || e2 != nil || !bytes.Equal(got, want) {
						t.Fatal("implicit rejection parity", e, e2)
					}
				}
			} else {
				dk, e := observed.NewDecapsulationKey1024WithObserver(seed, o)
				if e != nil {
					t.Fatal(e)
				}
				pub = dk.EncapsulationKey().Bytes()
				standard, e := mlkem.NewDecapsulationKey1024(seed)
				if e != nil || !bytes.Equal(pub, standard.Encapsulator().Bytes()) {
					t.Fatal("keyGen parity", e)
				}
				ek, e := observed.NewEncapsulationKey1024WithObserver(inputPub, o)
				if e != nil {
					t.Fatal(e)
				}
				k, c = ek.EncapsulateInternal(rnd)
				stdPub, e := mlkem.NewEncapsulationKey1024(inputPub)
				if e != nil {
					t.Fatal(e)
				}
				sk, sc, e := mlkemtest.Encapsulate1024(stdPub, rnd[:])
				if e != nil || !bytes.Equal(k, sk) || !bytes.Equal(c, sc) {
					t.Fatal("encap exact", e)
				}
				for _, bad := range []bool{false, true} {
					ct := append([]byte{}, sc...)
					if bad {
						ct[0] ^= 1
					}
					got, e := dk.Decapsulate(ct)
					want, e2 := standard.Decapsulate(ct)
					if e != nil || e2 != nil || !bytes.Equal(got, want) {
						t.Fatal("implicit rejection parity", e, e2)
					}
				}
			}
			if fmt.Sprintf("%X", sha256.Sum256(pub)) != v.publicKeySHA256 || fmt.Sprintf("%X", sha256.Sum256(c)) != v.ciphertextSHA256 || strings.ToUpper(hex.EncodeToString(k)) != v.sharedSecretHex {
				t.Fatal("NIST ACVP known answer")
			}
			titles := []string{}
			for _, s := range steps {
				titles = append(titles, s.Title)
			}
			for _, want := range []string{"ML-KEM 实际种子展开", "ML-KEM 实际A[0,0]拒绝采样", "ML-KEM 实际CBD噪声采样", "ML-KEM 实际NTT首多项式层内首个蝶形", "ML-KEM 实际K-PKE加密与压缩", "ML-KEM 实际隐式拒绝选择完成"} {
				if !strings.Contains(strings.Join(titles, "\n"), want) {
					t.Fatal("missing", want)
				}
			}
		})
	}
}
func TestNativeTraceDispatcherBoundsAndAuthenticationFailure(t *testing.T) {
	r, e := handle(request{Command: "zucCrypt", Key: encoded(make([]byte, 16)), IV: encoded(make([]byte, 16)), Input: encoded(make([]byte, 10000)), LearningTrace: true, inputPresent: true})
	if e != nil {
		t.Fatal(e)
	}
	steps, ok := r["learningSteps"].([]observer.Step)
	if !ok || len(steps) != 131 {
		t.Fatalf("native trace contract %T %d", r["learningSteps"], len(steps))
	}
	quiet, e := handle(request{Command: "zucCrypt", Key: encoded(make([]byte, 16)), IV: encoded(make([]byte, 16)), Input: encoded(make([]byte, 10000)), inputPresent: true})
	if e != nil || quiet["learningSteps"] != nil || quiet["output"] != r["output"] {
		t.Fatal("no-observer contract", e)
	}
	tr := &nativeTrace{}
	for i := 0; i < 10000; i++ {
		tr.collect(observer.Step{Title: "test", Formula: "x", Values: []observer.Value{observer.Text("v", "1")}})
	}
	if len(tr.steps) != 512 || tr.omitted != 9488 || tr.chars > 2*1024*1024 {
		t.Fatal("trace budget")
	}
	master, e := sm9.GenerateEncryptMasterKey(constantReader(0x22))
	if e != nil {
		t.Fatal(e)
	}
	user, e := master.GenerateUserKey([]byte("Alice"), 3)
	if e != nil {
		t.Fatal(e)
	}
	der, e := marshalSM9UserPrivate(user.Bytes(), master.PublicKey().Bytes())
	if e != nil {
		t.Fatal(e)
	}
	ct, e := sm9.EncryptASN1(constantReader(0x33), master.PublicKey(), []byte("Alice"), 3, []byte("TEST_ONLY"), sm9.DefaultEncrypterOpts)
	if e != nil {
		t.Fatal(e)
	}
	ct[len(ct)-1] ^= 1
	failed, e := handle(request{Command: "sm9Decrypt", UserPrivate: encoded(der), Identity: encoded([]byte("Alice")), Ciphertext: encoded(ct), LearningTrace: true})
	if e == nil || failed != nil {
		t.Fatal("failed C3 leaked candidate trace", e)
	}
}

func TestNativeTraceConcurrentRequestIsolationAndAuthenticatedModes(t *testing.T) {
	var wg sync.WaitGroup
	failures := make(chan error, 16)
	for task := 0; task < 16; task++ {
		wg.Add(1)
		go func(task int) {
			defer wg.Done()
			key := bytes.Repeat([]byte{byte(task + 1)}, 16)
			iv := bytes.Repeat([]byte{byte(32 + task)}, 16)
			r := request{Command: "zucCrypt", Key: encoded(key), IV: encoded(iv), Input: encoded([]byte("TEST_ONLY concurrent")), LearningTrace: true, inputPresent: true}
			actual, e := handle(r)
			if e != nil {
				failures <- e
				return
			}
			r.LearningTrace = false
			quiet, e := handle(r)
			if e != nil || actual["output"] != quiet["output"] {
				failures <- fmt.Errorf("task %d cross-request output", task)
				return
			}
			steps := actual["learningSteps"].([]observer.Step)
			if len(steps) != 131 || steps[0].Title != "ZUC 实际密钥/IV装载" {
				failures <- fmt.Errorf("task %d crossed trace", task)
			}
		}(task)
	}
	wg.Wait()
	close(failures)
	for e := range failures {
		t.Fatal(e)
	}
	for _, mode := range []string{"GXM", "MUR"} {
		req := request{Command: "zucAuthSeal", Purpose: mode, Key: encoded(bytes.Repeat([]byte{0x11}, 16)), HashKey: encoded(bytes.Repeat([]byte{0x22}, 16)), IV: encoded(bytes.Repeat([]byte{0x44}, 16)), Input: encoded([]byte("TEST_ONLY authenticated native states")), AAD: encoded([]byte("aad")), TagSize: 13, LearningTrace: true}
		if mode == "MUR" {
			req.TagKey = encoded(bytes.Repeat([]byte{0x33}, 16))
		}
		sealed, e := handle(req)
		if e != nil {
			t.Fatal(e)
		}
		req.LearningTrace = false
		quiet, e := handle(req)
		if e != nil || sealed["output"] != quiet["output"] {
			t.Fatal(mode, "observation changed authenticated cipher", e)
		}
		req.LearningTrace = true
		req.Command = "zucAuthOpen"
		req.Input = sealed["output"].(string)
		opened, e := handle(req)
		if e != nil || opened["output"] != encoded([]byte("TEST_ONLY authenticated native states")) {
			t.Fatal(mode, e)
		}
		ct, _ := decode(req.Input, "ct")
		ct[len(ct)-1] ^= 1
		req.Input = encoded(ct)
		bad, e := handle(req)
		if e == nil || bad != nil {
			t.Fatal(mode, "failed authentication published candidate trace")
		}
	}
	for _, profile := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		pubSize, ctSize, _ := mlkemSizes(profile)
		for _, req := range []request{{Command: "mlkemGenerate", ParameterSet: profile, Key: encoded(make([]byte, 63))}, {Command: "mlkemEncapsulate", ParameterSet: profile, PublicKey: encoded(bytes.Repeat([]byte{0xff}, pubSize))}, {Command: "mlkemDecapsulate", ParameterSet: profile, Key: encoded(make([]byte, 64)), Ciphertext: encoded(make([]byte, ctSize-1))}} {
			req.LearningTrace = true
			bad, e := handle(req)
			if e == nil || bad != nil {
				t.Fatal(profile, "invalid observed request accepted")
			}
		}
	}
	if e := selfTestNativeObservers(); e != nil {
		t.Fatal(e)
	}
}
