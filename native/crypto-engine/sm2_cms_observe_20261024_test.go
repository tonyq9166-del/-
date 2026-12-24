package main

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// Fixed public test randomness makes old/observed executions comparable without
// depending on optional randutil single-byte reads. No production RNG is changed.
type sm2TraceFixedRandom struct{ draws int }

func (r *sm2TraceFixedRandom) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0x44
	}
	if len(p) > 1 {
		r.draws++
	}
	return len(p), nil
}
func sm2TraceValue(t *testing.T, steps []observer.Step, label string) []byte {
	t.Helper()
	for _, s := range steps {
		for _, v := range s.Values {
			if v.Label == label {
				b, e := hex.DecodeString(v.Hex)
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
		}
	}
	t.Fatalf("missing actual trace value %q", label)
	return nil
}
func sm2TraceOpenSSL(t *testing.T, args []string, input []byte) []byte {
	t.Helper()
	cmd := exec.Command(std03OpenSSL(t), args...)
	cmd.Stdin = bytes.NewReader(input)
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("independent OpenSSL: %v: %s", e, out)
	}
	return out
}

func TestSM2ObservedActualSignEncryptParity20261024(t *testing.T) {
	material := std03SM2(t, 20261024)
	key := material.key
	msg := []byte("PUBLIC TEST ONLY\x00 SM2 actual arithmetic")
	var steps []observer.Step
	observe := func(s observer.Step) { steps = append(steps, s) }
	a, b := &sm2TraceFixedRandom{}, &sm2TraceFixedRandom{}
	original, e := key.Sign(a, msg, sm2.DefaultSM2SignerOpts)
	if e != nil {
		t.Fatal(e)
	}
	actual, e := key.WithObserver(observe).Sign(b, msg, sm2.DefaultSM2SignerOpts)
	if e != nil || !bytes.Equal(original, actual) || a.draws != 1 || b.draws != 1 {
		t.Fatalf("observer changed actual signature or random consumption %v %d/%d", e, a.draws, b.draws)
	}
	k := new(big.Int).SetBytes(sm2TraceValue(t, steps, "实际k"))
	r := new(big.Int).SetBytes(sm2TraceValue(t, steps, "实际r"))
	s := new(big.Int).SetBytes(sm2TraceValue(t, steps, "实际s"))
	n := key.Curve.Params().N
	eHash := sm2TraceValue(t, steps, "实际e")
	za := sm2TraceValue(t, steps, "ZA")
	if !bytes.Equal(sm2TraceOpenSSL(t, []string{"dgst", "-sm3", "-binary"}, append(append([]byte{}, za...), msg...)), eHash) {
		t.Fatal("actual e differs from independent SM3(ZA||M)")
	}
	point := sm2TraceValue(t, steps, "实际R")
	expectedR := new(big.Int).Add(new(big.Int).SetBytes(point[1:33]), new(big.Int).SetBytes(eHash))
	expectedR.Mod(expectedR, n)
	expectedS := new(big.Int).Mul(r, key.D)
	expectedS.Sub(k, expectedS)
	inverse := new(big.Int).ModInverse(new(big.Int).Add(key.D, big.NewInt(1)), n)
	expectedS.Mul(expectedS, inverse).Mod(expectedS, n)
	if r.Cmp(expectedR) != 0 || s.Cmp(expectedS) != 0 {
		t.Fatal("actual SM2 r/s arithmetic inconsistent")
	}
	dir := t.TempDir()
	pub, e := smx509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(dir, "pub.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0600)
	os.WriteFile(filepath.Join(dir, "sig.der"), actual, 0600)
	sm2TraceOpenSSL(t, []string{"pkeyutl", "-verify", "-pubin", "-inkey", filepath.Join(dir, "pub.pem"), "-rawin", "-digest", "sm3", "-pkeyopt", "distid:1234567812345678", "-sigfile", filepath.Join(dir, "sig.der")}, msg)
	steps = nil
	a, b = &sm2TraceFixedRandom{}, &sm2TraceFixedRandom{}
	ct, e := sm2.EncryptASN1(a, &key.PublicKey, msg)
	if e != nil {
		t.Fatal(e)
	}
	observed, e := sm2.EncryptASN1WithObserver(b, &key.PublicKey, msg, observe)
	if e != nil || !bytes.Equal(ct, observed) || a.draws != 1 || b.draws != 1 {
		t.Fatal("observer changed encryption or RNG", e)
	}
	cek := sm2TraceValue(t, steps, "实际t")
	c2 := sm2TraceValue(t, steps, "实际C2")
	for i := range msg {
		if c2[i] != (msg[i] ^ cek[i]) {
			t.Fatal("actual C2 XOR mismatch")
		}
	}
	shared := sm2TraceValue(t, steps, "实际x2||y2")
	preimage := append(append(append([]byte{}, shared[:32]...), msg...), shared[32:]...)
	if !bytes.Equal(sm2TraceOpenSSL(t, []string{"dgst", "-sm3", "-binary"}, preimage), sm2TraceValue(t, steps, "实际C3")) {
		t.Fatal("actual C3 differs from independent OpenSSL")
	}
	os.WriteFile(filepath.Join(dir, "private.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: material.privateDER}), 0600)
	if !bytes.Equal(sm2TraceOpenSSL(t, []string{"pkeyutl", "-decrypt", "-inkey", filepath.Join(dir, "private.pem")}, observed), msg) {
		t.Fatal("OpenSSL rejects actual observed SM2 ciphertext")
	}
	steps = nil
	plain, e := sm2.Decrypt(key.WithObserver(observe), ct)
	if e != nil || !bytes.Equal(plain, msg) || len(steps) == 0 {
		t.Fatal("observed actual decrypt", e)
	}
	bad := append([]byte{}, ct...)
	bad[len(bad)-1] ^= 1
	steps = nil
	if p, e := sm2.Decrypt(key.WithObserver(observe), bad); e == nil || p != nil || len(steps) != 0 {
		t.Fatal("bad C3 released candidate learning/plaintext")
	}
	// A callback only receives owned strings; mutation and panic cannot change math.
	broken := func(step observer.Step) {
		if len(step.Values) > 0 {
			step.Values[0].Hex = "modified"
		}
		panic("observer test")
	}
	signed, e := key.WithObserver(broken).Sign(&sm2TraceFixedRandom{}, msg, sm2.DefaultSM2SignerOpts)
	if e != nil || !bytes.Equal(signed, original) {
		t.Fatal("observer changed original operation")
	}
}

func TestSM2ObservedAuthAndSignedHelpers20261024(t *testing.T) {
	m := std03SM2(t, 20261025)
	msg := []byte{0, 255, 10, 128, 1, 0, 65}
	fixture := map[string]any{"notice": "PUBLIC TEST ONLY. Ephemeral test keys never enter production resources.", "certificate": encoded(m.cert.Raw), "privateKey": encoded(m.privateDER), "message": encoded(msg)}
	for _, mode := range []string{"GCM", "CCM"} {
		var steps []observer.Step
		o := func(s observer.Step) { steps = append(steps, s) }
		der, e := sealSM2Auth2026Observed(msg, m.cert, mode, true, o)
		if e != nil {
			t.Fatal(e)
		}
		var outer auth2026Wrapper
		asn1.Unmarshal(der, &outer)
		var body auth2026Body
		asn1.Unmarshal(outer.Content.Bytes, &body)
		aad, e := asn1.MarshalWithParams(body.Attributes, "set")
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(aad, sm2TraceValue(t, steps, "实际受保护AAD DER")) || !bytes.Equal(body.MAC, sm2TraceValue(t, steps, "实际T")) || !bytes.Equal(body.Content.Encrypted, sm2TraceValue(t, steps, "实际C")) {
			t.Fatal("observed AAD/ciphertext/tag is not actual returned DER")
		}
		key := sm2TraceValue(t, steps, "实际CEK")
		nonce := sm2TraceValue(t, steps, "实际Nonce")
		fixture[mode] = map[string]any{"der": encoded(der), "key": encoded(key), "nonce": encoded(nonce), "aad": encoded(aad), "ciphertext": encoded(body.Content.Encrypted), "tag": encoded(body.MAC)}
		steps = nil
		plain, e := openSM2Auth2026Observed(der, m.cert, m.key, o)
		if e != nil || !bytes.Equal(plain, msg) || len(steps) == 0 {
			t.Fatal("auth actual helper", e)
		}
		body.MAC[0] ^= 1
		inner, _ := asn1.Marshal(body)
		outer.Content.Bytes = inner
		outer.Content.FullBytes = nil
		bad, _ := asn1.Marshal(outer)
		steps = nil
		if plain, e := openSM2Auth2026Observed(bad, m.cert, m.key, o); e == nil || plain != nil || len(steps) != 0 {
			t.Fatal("AEAD failure released candidate CEK/learning")
		}
	}
	for _, detached := range []bool{false, true} {
		var steps []observer.Step
		der, e := sm2Signed2026Observed(msg, m.cert, m.key, detached, func(s observer.Step) { steps = append(steps, s) })
		if e != nil {
			t.Fatal(e)
		}
		p, e := pkcs7.Parse(der)
		if e != nil {
			t.Fatal(e)
		}
		if detached {
			p.Content = msg
		}
		if e = p.Verify(); e != nil {
			t.Fatal(e)
		}
		actualAttrs := sm2TraceValue(t, steps, "实际signedAttrs DER")
		if !bytes.Equal(actualAttrs, sm2TraceValue(t, steps, "实际M")) {
			t.Fatal("CMS SM2 message is not actual DER attributes")
		}
		if !bytes.Equal(p.Signers[0].EncryptedDigest, sm2TraceValue(t, steps, "实际签名DER")) {
			t.Fatal("CMS signature differs from observed return")
		}
	}
	if path := os.Getenv("SM2_OBSERVER_FIXTURE_PATH"); path != "" {
		data, _ := json.MarshalIndent(fixture, "", "  ")
		os.MkdirAll(filepath.Dir(path), 0700)
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestSM2ObservedAgreementCommandOwnership20261024(t *testing.T) {
	a, e := sm2.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	b, e := sm2.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	req := request{Command: "sm2Agreement", UserPrivate: encoded(a.D.FillBytes(make([]byte, 32))), PeerUserPrivate: encoded(b.D.FillBytes(make([]byte, 32))), Identity: encoded([]byte("Alice")), PeerIdentity: encoded([]byte("Bob")), Length: 32, LearningTrace: true}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := req
			id := []byte{'A', 'l', 'i', 'c', 'e', byte(i)}
			local.Identity = encoded(id)
			r, e := handle(local)
			if e != nil {
				errs <- e
				return
			}
			steps := r["learningSteps"].([]observer.Step)
			if r["confirmed"] != true || len(steps) == 0 || r["initiatorTemporary"] == nil {
				errs <- os.ErrInvalid
			}
			for _, step := range steps {
				for _, v := range step.Values {
					if v.Label == "ID" {
						got, _ := hex.DecodeString(v.Hex)
						if !bytes.Equal(got, id) && !bytes.Equal(got, []byte("Bob")) {
							errs <- os.ErrInvalid
							return
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	req.LearningTrace = false
	r, e := handle(req)
	if e != nil || len(r) != 2 || r["learningSteps"] != nil {
		t.Fatal("default agreement contract changed", e)
	}
}

func TestSM2AuthAEADPublishedRFC8998Vectors20261024(t *testing.T) {
	// RFC8998 Appendix A is an independent published vector, not a round trip.
	unhex := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	key := unhex("0123456789abcdeffedcba9876543210")
	nonce := unhex("00001234567800000000abcd")
	aad := unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
	plain := unhex("aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddddeeeeeeeeeeeeeeeeffffffffffffffffeeeeeeeeeeeeeeeeaaaaaaaaaaaaaaaa")
	for _, tc := range []struct {
		mode       string
		ciphertext string
		tag        string
	}{{"GCM", "17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d", "83de3541e4c2b58177e065a9bf7b62ec"}, {"CCM", "48af93501fa62adbcd414cce6034d895dda1bf8f132f042098661572e7483094fd12e518ce062c98acee28d95df4416bed31a2f04476c18bb40c84a74b97dc5b", "16842d4fa186f56ab33256971fa110f4"}} {
		oid := sm4GCMOID2026
		if tc.mode == "CCM" {
			oid = sm4CCMOID2026
		}
		a, e := auth2026AEAD(key, oid, auth2026Parameters{Nonce: nonce, TagLength: 16})
		if e != nil {
			t.Fatal(e)
		}
		expected := append(unhex(tc.ciphertext), unhex(tc.tag)...)
		actual := a.Seal(nil, nonce, plain, aad)
		if !bytes.Equal(actual, expected) {
			t.Fatalf("RFC8998 %s actual primitive mismatch", tc.mode)
		}
	}
}

func TestSM2ObservedRequestCommands20261024(t *testing.T) {
	a, b := std03SM2(t, 20261026), std03SM2(t, 20261027)
	msg := []byte{0, 255, 65, 10, 128}
	has := func(r map[string]any, title string) bool {
		steps, ok := r["learningSteps"].([]observer.Step)
		if !ok {
			return false
		}
		for _, s := range steps {
			if s.Title == title {
				return true
			}
		}
		return false
	}
	for _, mode := range []string{"GCM", "CCM"} {
		sealed, e := handle(request{Command: "sm2AuthSeal", ParameterSet: mode, Certificate: encoded(b.cert.Raw), Input: encoded(msg), LearningTrace: true})
		if e != nil || !has(sealed, "SM2实际加密点与KDF") || !has(sealed, "SM2实际鉴别信封加密") {
			t.Fatal("AuthSeal request did not reach actual observer", e)
		}
		opened, e := handle(request{Command: "sm2AuthOpen", Certificate: encoded(b.cert.Raw), PrivateKey: encoded(b.privateDER), Ciphertext: sealed["ciphertext"].(string), LearningTrace: true})
		if e != nil || !has(opened, "SM2实际解密与C3确认") || opened["content"] != encoded(msg) {
			t.Fatal("AuthOpen actual observer", e)
		}
		raw := std03Decode(t, sealed["ciphertext"].(string))
		raw[len(raw)-1] ^= 1
		r, e := handle(request{Command: "sm2AuthOpen", Certificate: encoded(b.cert.Raw), PrivateKey: encoded(b.privateDER), Ciphertext: encoded(raw), LearningTrace: true})
		if e == nil || r != nil {
			t.Fatal("failed authentication request exposed candidate trace")
		}
	}
	for _, profile := range []string{"", "sm2-2026"} {
		for _, detached := range []bool{false, true} {
			r, e := handle(request{Command: "pkcs7Sign", ParameterSet: profile, Certificate: encoded(a.cert.Raw), PrivateKey: encoded(a.privateDER), Input: encoded(msg), Detached: detached, LearningTrace: true})
			if e != nil || !has(r, "SM2实际签名随机数与点") || !has(r, "CMS实际DER签名属性") {
				t.Fatal("CMS signer request actual trace", e)
			}
			v, e := handle(request{Command: "pkcs7Verify", Signature: r["signature"].(string), Detached: detached, Input: encoded(msg), LearningTrace: true})
			if e != nil || v["verified"] != true || !has(v, "CMS实际原文摘要核对") || !has(v, "CMS实际验签结果") || !has(v, "SM2实际验签点与t") || !has(v, "SM2实际验签R比较") {
				t.Fatal("CMS verify request actual trace", e)
			}
			v, e = handle(request{Command: "pkcs7Verify", Signature: r["signature"].(string), Detached: detached, Input: encoded(msg)})
			if e != nil || v["verified"] != true || v["learningSteps"] != nil {
				t.Fatal("nil default CMS verification changed", e)
			}
		}
	}
	created, e := handle(request{Command: "standardContainer2026", Purpose: "signed-envelope-create", ParameterSet: "SM2", Context: "GCM", Certificate: encoded(a.cert.Raw), PrivateKey: encoded(a.privateDER), RecipientCertificate: encoded(b.cert.Raw), Input: encoded(msg), LearningTrace: true})
	if e != nil || !has(created, "SM2实际签名随机数与点") || !has(created, "SM2实际加密点与KDF") {
		t.Fatal("standard signed envelope did not bind actual SM2 observer", e)
	}
	opened, e := handle(request{Command: "standardContainer2026", Purpose: "signed-envelope-open", ParameterSet: "SM2", Certificate: encoded(b.cert.Raw), PrivateKey: encoded(b.privateDER), Ciphertext: created["ciphertext"].(string), LearningTrace: true})
	if e != nil || opened["plaintext"] != encoded(msg) || !has(opened, "SM2实际解密与C3确认") || !has(opened, "CMS实际验签字节") {
		t.Fatal("standard signed open actual trace", e)
	}
	agreement, e := handle(request{Command: "standardContainer2026", Purpose: "agreement-create", ParameterSet: "SM2", Certificate: encoded(a.cert.Raw), PeerCertificate: encoded(b.cert.Raw), UserPrivate: encoded(a.privateDER), PeerUserPrivate: encoded(b.privateDER), Identity: encoded([]byte("Alice")), PeerIdentity: encoded([]byte("Bob")), Length: 32, LearningTrace: true})
	if e != nil || agreement["confirmed"] != true || !has(agreement, "SM2实际MQV共享点") || !has(agreement, "SM2实际协商KDF") {
		t.Fatal("standard agreement did not reach actual observer", e)
	}
}

func TestSM2ObservedVerifyParityAndFailures20261024(t *testing.T) {
	m := std03SM2(t, 20261028)
	msg := []byte("PUBLIC TEST ONLY exact verify input")
	sig, e := m.key.Sign(rand.Reader, msg, sm2.DefaultSM2SignerOpts)
	if e != nil {
		t.Fatal(e)
	}
	badSig := append([]byte{}, sig...)
	badSig[len(badSig)-1] ^= 1
	for _, tc := range []struct {
		msg, sig []byte
		want     bool
	}{{msg, sig, true}, {append(append([]byte{}, msg...), 0), sig, false}, {msg, badSig, false}, {msg, sig[:len(sig)-1], false}, {msg, []byte{48, 0}, false}} {
		var steps []observer.Step
		got := sm2.VerifyASN1WithSM2AndObserver(&m.key.PublicKey, nil, tc.msg, tc.sig, func(s observer.Step) { steps = append(steps, s) })
		if got != tc.want || got != sm2.VerifyASN1WithSM2(&m.key.PublicKey, nil, tc.msg, tc.sig) {
			t.Fatal("observer changed verification verdict")
		}
		if got {
			r := sm2TraceValue(t, steps, "实际R")
			received := sm2TraceValue(t, steps, "接收r")
			if new(big.Int).SetBytes(r).Cmp(new(big.Int).SetBytes(received)) != 0 {
				t.Fatal("actual R compare inconsistent")
			}
		}
	}
	// Existing X509 algorithm/public-key rejection is retained with observers.
	if e := m.cert.CheckSignatureWithObserver(smx509.SHA256WithRSA, msg, sig, func(observer.Step) {}); e == nil {
		t.Fatal("observer bypassed X509 algorithm/key type check")
	}
	if !sm2.VerifyASN1WithSM2AndObserver(&m.key.PublicKey, nil, msg, sig, func(s observer.Step) {
		if len(s.Values) > 0 {
			s.Values[0].Hex = "changed"
		}
		panic("observer")
	}) {
		t.Fatal("observer mutation/panic changed verification")
	}
}
