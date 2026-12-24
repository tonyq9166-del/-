package main

import (
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"testing"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/smx509"
)

// Contract/negative coverage only. Independent live GoTLCP CKE vectors are
// exercised separately against the built executable and desktop bridge.
func TestDatagramSM9PremasterContract(t *testing.T) {
	master, err := sm9.GenerateEncryptMasterKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := []byte("PUBLIC TEST ONLY DTLCP server")
	user, err := master.GenerateUserKey(uid, 3)
	if err != nil {
		t.Fatal(err)
	}
	key, err := smx509.MarshalPKCS8PrivateKey(user)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := master.PublicKey().MarshalASN1()
	if err != nil {
		t.Fatal(err)
	}
	pms := make([]byte, 48)
	pms[0], pms[1] = 1, 1
	if _, err = rand.Read(pms[2:]); err != nil {
		t.Fatal(err)
	}
	ct, err := sm9.EncryptASN1(rand.Reader, master.PublicKey(), uid, 3, pms, nil)
	if err != nil {
		t.Fatal(err)
	}
	steps := 0
	req := request{Command: "datagramPremasterDecrypt", ParameterSet: "SM9", Purpose: "dtlcp-sm9-gmt0024", Context: "0101", PrivateKey: encoded(key), MasterPublic: encoded(pub), Identity: encoded(uid), Ciphertext: encoded(ct), LearningTrace: true, observer: func(observer.Step) { steps++ }}
	result, err := handleDatagramPremaster(req)
	if err != nil {
		t.Fatal(err)
	}
	if result["output"] != encoded(pms) || result["masterPublicMatched"] != true || result["ciphertextAuthenticated"] != true || result["trustChecked"] != false || result["sessionAuthenticated"] != false || steps != 0 {
		t.Fatal("unverified candidate/trust/observer contract", result, steps)
	}
	bare, err := user.MarshalASN1()
	if err != nil {
		t.Fatal(err)
	}
	bareReq := req
	bareReq.PrivateKey = encoded(bare)
	bareOut, err := handleDatagramPremaster(bareReq)
	if err != nil || bareOut["output"] != encoded(pms) || bareOut["masterPublicMatched"] != true || bareOut["embeddedMasterPublicMatched"] != false || bareOut["privateMasterMathematicallyChecked"] != true {
		t.Fatal("bare key must verify actual pairing without inventing an embedded field", bareOut, err)
	}
	wrongPurposeKey, err := master.GenerateUserKey(uid, 2)
	if err != nil {
		t.Fatal(err)
	}
	wrongPurposeDER, err := smx509.MarshalPKCS8PrivateKey(wrongPurposeKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongPurpose := req
	wrongPurpose.PrivateKey = encoded(wrongPurposeDER)
	wrongPurposeCipher, err := sm9.EncryptASN1(rand.Reader, master.PublicKey(), uid, 2, pms, nil)
	if err != nil {
		t.Fatal(err)
	}
	// C3 is valid for this hid02 key/ciphertext pair, but the IBC profile
	// requires a mathematical hid03 binding, not merely successful C3.
	wrongPurpose.Ciphertext = encoded(wrongPurposeCipher)
	if out, e := handleDatagramPremaster(wrongPurpose); e == nil || out != nil {
		t.Fatal("agreement hid02 key accepted for encryption hid03", out, e)
	}
	other, err := sm9.GenerateEncryptMasterKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := other.PublicKey().MarshalASN1()
	if err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		name string
		f    func(*request)
	}{
		{"purpose", func(r *request) { r.Purpose = "dtlcp-premaster" }},
		{"version", func(r *request) { r.Context = "fefd" }},
		{"algorithm", func(r *request) { r.ParameterSet = "SM2" }},
		{"identity", func(r *request) { r.Identity = encoded([]byte("wrong identity")) }},
		{"empty identity", func(r *request) { r.Identity = "" }},
		{"master mismatch", func(r *request) { r.MasterPublic = encoded(otherPub) }},
		{"trailing private", func(r *request) { r.PrivateKey = encoded(append(append([]byte{}, key...), 0)) }},
		{"trailing cipher", func(r *request) { r.Ciphertext = encoded(append(append([]byte{}, ct...), 0)) }},
		{"truncated cipher", func(r *request) { r.Ciphertext = encoded(ct[:len(ct)-1]) }},
		{"corrupt C3", func(r *request) {
			var c struct {
				Type   int
				C1     asn1.BitString
				C3, C2 []byte
			}
			asn1.Unmarshal(ct, &c)
			c.C3[0] ^= 1
			b, _ := asn1.Marshal(c)
			r.Ciphertext = encoded(b)
		}},
		{"unexercised mode", func(r *request) {
			var c struct {
				Type   int
				C1     asn1.BitString
				C3, C2 []byte
			}
			asn1.Unmarshal(ct, &c)
			c.Type = 4
			b, _ := asn1.Marshal(c)
			r.Ciphertext = encoded(b)
		}},
		{"oversize identity", func(r *request) { r.Identity = base64.StdEncoding.EncodeToString(make([]byte, 65536)) }},
	}
	for _, tt := range mutations {
		t.Run(tt.name, func(t *testing.T) {
			bad := req
			tt.f(&bad)
			out, e := handleDatagramPremaster(bad)
			if e == nil || out != nil || steps != 0 {
				t.Fatal("must reject with no candidate or observer", out, e, steps)
			}
		})
	}
	for _, n := range []int{0, 47, 49} {
		plain := make([]byte, n)
		if n >= 2 {
			plain[0] = 1
			plain[1] = 1
		}
		c, e := sm9.EncryptASN1(rand.Reader, master.PublicKey(), uid, 3, plain, nil)
		if e != nil {
			if n == 0 {
				continue
			}
			t.Fatal(e)
		}
		bad := req
		bad.Ciphertext = encoded(c)
		if out, e := handleDatagramPremaster(bad); e == nil || out != nil {
			t.Fatal("invalid PMS length accepted", n, out)
		}
	}
	wrong := append([]byte{}, pms...)
	wrong[1] = 2
	c, err := sm9.EncryptASN1(rand.Reader, master.PublicKey(), uid, 3, wrong, nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := req
	bad.Ciphertext = encoded(c)
	if out, e := handleDatagramPremaster(bad); e == nil || out != nil || steps != 0 {
		t.Fatal("wrong PMS version accepted", out, e)
	}
}
