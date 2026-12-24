package sm9

// Toolbox extension: verify the imported user key against its actual
// master public key, identity and hid, using the existing SM9 pairing.
// GB/T41389-2022 SM9 user key: d_e=[k_e/(H1(ID||hid)+k_e)]P2.
import (
	"crypto/subtle"

	"github.com/emmansun/gmsm/internal/sm9/bn256"
)

func (priv *EncryptPrivateKey) ValidateUserKey(uid []byte, hid byte) bool {
	if priv == nil || priv.PrivateKey == nil || priv.PrivateKey.IsInfinity() || priv.EncryptMasterPublicKey == nil || priv.MasterPublicKey == nil || priv.MasterPublicKey.IsInfinity() || len(uid) == 0 {
		return false
	}
	// The upstream DER decoder checks the curve equation. G2 additionally
	// requires subgroup membership; use the exact N scalar (no reduction).
	g2Order, err := new(bn256.G2).ScalarMult(priv.PrivateKey, bn256.OrderBytes)
	if err != nil || !g2Order.IsInfinity() {
		return false
	}
	g1Order, err := new(bn256.G1).ScalarMult(priv.MasterPublicKey, bn256.OrderBytes)
	if err != nil || !g1Order.IsInfinity() {
		return false
	}
	q := priv.EncryptMasterPublicKey.GenerateUserPublicKey(uid, hid)
	if q.IsInfinity() {
		return false
	}
	actual := bn256.PairPrecomp(q, priv.getPrecomp()).Marshal()
	expected := priv.EncryptMasterPublicKey.pair().Marshal()
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
