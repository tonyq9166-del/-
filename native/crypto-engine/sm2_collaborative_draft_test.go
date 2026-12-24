package main

// Research-only oracle for the local consultation draft, sections 6 and 7.
// This is NOT a claim of GM/T 0144-2025 conformance and is not in the binary.
// Fixed secret scalars below are public test inputs, never production material.
import (
	"crypto/ecdsa"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/emmansun/gmsm/sm2"
)

func TestCollaborativeDraftFormula(t *testing.T) {
	c := sm2.P256()
	n := c.Params().N
	one := big.NewInt(1)
	mod := func(v *big.Int) *big.Int { return new(big.Int).Mod(v, n) }
	msg, uid := []byte("协同签名公式验算"), []byte("1234567812345678")
	for i := int64(2); i < 34; i++ {
		d1, d2 := big.NewInt(i), big.NewInt(i+37)
		k1, k2 := big.NewInt(i+103), big.NewInt(i+211)
		p1x, p1y := c.ScalarBaseMult(d1.Bytes())
		p2x, p2y := c.ScalarBaseMult(d2.Bytes())
		ax, ay := c.ScalarMult(p2x, p2y, d1.Bytes())
		minusY := new(big.Int).Sub(c.Params().P, c.Params().Gy)
		ax, ay = c.Add(ax, ay, c.Params().Gx, minusY)
		bx, by := c.ScalarMult(p1x, p1y, d2.Bytes())
		bx, by = c.Add(bx, by, c.Params().Gx, minusY)
		if ax.Cmp(bx) != 0 || ay.Cmp(by) != 0 {
			t.Fatal("parties disagree on aggregate public key")
		}
		pub := &ecdsa.PublicKey{Curve: c, X: ax, Y: ay}
		hash, err := sm2.CalculateSM2Hash(pub, msg, uid)
		if err != nil {
			t.Fatal(err)
		}
		qx, qy := c.ScalarMult(p2x, p2y, k1.Bytes())
		kx, ky := c.ScalarBaseMult(k2.Bytes())
		x, _ := c.Add(qx, qy, kx, ky)
		r := mod(new(big.Int).Add(new(big.Int).SetBytes(hash), x))
		s2 := mod(new(big.Int).Mul(new(big.Int).ModInverse(d2, n), new(big.Int).Add(r, k2)))
		s := mod(new(big.Int).Sub(new(big.Int).Mul(new(big.Int).ModInverse(d1, n), new(big.Int).Add(k1, s2)), r))
		if r.Sign() == 0 || s.Sign() == 0 {
			t.Fatal("unexpected degenerate fixture")
		}
		sig, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		if !sm2.VerifyASN1WithSM2(pub, uid, msg, sig) {
			t.Fatal("ordinary SM2 verifier rejects collaborative signature")
		}
		if sm2.VerifyASN1WithSM2(pub, uid, append(append([]byte{}, msg...), 0), sig) || sm2.VerifyASN1WithSM2(pub, []byte("wrong identity"), msg, sig) {
			t.Fatal("changed message or identity accepted")
		}
		bad, _ := asn1.Marshal(struct{ R, S *big.Int }{r, mod(new(big.Int).Add(s, one))})
		if sm2.VerifyASN1WithSM2(pub, uid, msg, bad) {
			t.Fatal("modified response accepted")
		}
		// Independent single-party formula is a test oracle only. The runtime
		// collaboration must never reconstruct this complete private scalar.
		d := mod(new(big.Int).Sub(new(big.Int).Mul(d1, d2), one))
		k := mod(new(big.Int).Add(new(big.Int).Mul(k1, d2), k2))
		expected := mod(new(big.Int).Mul(new(big.Int).ModInverse(new(big.Int).Add(d, one), n), new(big.Int).Sub(k, new(big.Int).Mul(r, d))))
		if s.Cmp(expected) != 0 {
			t.Fatal("signature differs from independent SM2 formula")
		}
	}
}

func TestCollaborativeDraftDegeneratePoints(t *testing.T) {
	c := sm2.P256()
	// Both shares individually valid is not enough: d1*d2=1 yields PA=O.
	d1 := big.NewInt(7)
	d2 := new(big.Int).ModInverse(d1, c.Params().N)
	x, y := c.ScalarBaseMult(d2.Bytes())
	x, y = c.ScalarMult(x, y, d1.Bytes())
	x, y = c.Add(x, y, c.Params().Gx, new(big.Int).Sub(c.Params().P, c.Params().Gy))
	if c.IsOnCurve(x, y) {
		t.Fatal("aggregate infinity unexpectedly accepted")
	}
	// Individually valid Q1 and k2*G may also cancel during signing.
	k1 := big.NewInt(11)
	k2 := new(big.Int).Mod(new(big.Int).Neg(new(big.Int).Mul(k1, d2)), c.Params().N)
	p2x, p2y := c.ScalarBaseMult(d2.Bytes())
	qx, qy := c.ScalarMult(p2x, p2y, k1.Bytes())
	kx, ky := c.ScalarBaseMult(k2.Bytes())
	x, y = c.Add(qx, qy, kx, ky)
	if c.IsOnCurve(x, y) {
		t.Fatal("nonce sum infinity unexpectedly accepted")
	}
}
