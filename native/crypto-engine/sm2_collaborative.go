package main

// Two-party arithmetic for the user-selected consultation drafts, not a claim
// of conformance to the published GM/T 0144 edition. No aggregate private key.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"math/big"
	"sync"

	"github.com/emmansun/gmsm/sm2"
)

func coScalar(b []byte) (*big.Int, error) {
	if len(b) != 32 {
		return nil, errors.New("部分私钥必须为32字节")
	}
	v := new(big.Int).SetBytes(b)
	if v.Sign() == 0 || v.Cmp(sm2.P256().Params().N) >= 0 {
		return nil, errors.New("部分私钥超出范围")
	}
	return v, nil
}
func coPoint(b []byte) (*big.Int, *big.Int, error) {
	if len(b) != 65 || b[0] != 4 {
		return nil, nil, errors.New("需要65字节未压缩SM2点")
	}
	x, y := elliptic.Unmarshal(sm2.P256(), b)
	if x == nil {
		return nil, nil, errors.New("无效SM2点")
	}
	return x, y, nil
}
func coRandom() ([]byte, error) {
	v, err := rand.Int(rand.Reader, new(big.Int).Sub(sm2.P256().Params().N, big.NewInt(1)))
	if err != nil {
		return nil, err
	}
	v.Add(v, big.NewInt(1))
	return v.FillBytes(make([]byte, 32)), nil
}
func coPublic(share []byte) ([]byte, error) {
	d, err := coScalar(share)
	if err != nil {
		return nil, err
	}
	defer d.SetInt64(0)
	x, y := sm2.P256().ScalarBaseMult(share)
	return elliptic.Marshal(sm2.P256(), x, y), nil
}
func coAggregate(share, peer []byte) ([]byte, error) {
	d, err := coScalar(share)
	if err != nil {
		return nil, err
	}
	defer d.SetInt64(0)
	x, y, err := coPoint(peer)
	if err != nil {
		return nil, err
	}
	c := sm2.P256()
	x, y = c.ScalarMult(x, y, share)
	x, y = c.Add(x, y, c.Params().Gx, new(big.Int).Sub(c.Params().P, c.Params().Gy))
	if !c.IsOnCurve(x, y) {
		return nil, errors.New("合成公钥为无穷远点，请重新生成分量")
	}
	return elliptic.Marshal(c, x, y), nil
}

type coSignRequest struct{ Hash, Q1 []byte }
type coSignResponse struct{ R, S2 []byte }

func coRespondConfirmed(share, public, message, identity []byte, request coSignRequest, accepted bool) (coSignResponse, error) {
	if !accepted {
		return coSignResponse{}, errors.New("协作方已拒绝消息")
	}
	if len(message) > 16*1024*1024 || len(identity) > 8191 {
		return coSignResponse{}, errors.New("消息或用户标识超限")
	}
	x, y, err := coPoint(public)
	if err != nil {
		return coSignResponse{}, err
	}
	hash, err := sm2.CalculateSM2Hash(&ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}, message, identity)
	if err != nil {
		return coSignResponse{}, err
	}
	if !bytes.Equal(hash, request.Hash) {
		return coSignResponse{}, errors.New("协作方重算消息摘要不一致")
	}
	return coRespond(share, request)
}

// Each object owns its secret copies and is consumed even when completion fails.
type coSignState struct {
	mu                                      sync.Mutex
	used                                    bool
	share, nonce, public, message, identity []byte
}

func (s *coSignState) clear() {
	clear(s.share)
	clear(s.nonce)
	s.share = nil
	s.nonce = nil
	s.used = true
}
func (s *coSignState) Cancel() { s.mu.Lock(); defer s.mu.Unlock(); s.clear() }
func coBegin(share, peer, message, identity []byte) (*coSignState, coSignRequest, error) {
	var request coSignRequest
	if len(message) > 16*1024*1024 || len(identity) > 8191 {
		return nil, request, errors.New("消息或用户标识超限")
	}
	public, err := coAggregate(share, peer)
	if err != nil {
		return nil, request, err
	}
	x, y, _ := coPoint(public)
	hash, err := sm2.CalculateSM2Hash(&ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}, message, identity)
	if err != nil {
		return nil, request, err
	}
	nonce, err := coRandom()
	if err != nil {
		return nil, request, err
	}
	px, py, _ := coPoint(peer)
	qx, qy := sm2.P256().ScalarMult(px, py, nonce)
	state := &coSignState{share: append([]byte(nil), share...), nonce: nonce, public: public, message: append([]byte(nil), message...), identity: append([]byte(nil), identity...)}
	return state, coSignRequest{Hash: hash, Q1: elliptic.Marshal(sm2.P256(), qx, qy)}, nil
}
func coRespond(share []byte, request coSignRequest) (coSignResponse, error) {
	var response coSignResponse
	d, err := coScalar(share)
	if err != nil {
		return response, err
	}
	defer d.SetInt64(0)
	if len(request.Hash) != 32 {
		return response, errors.New("SM2摘要必须为32字节")
	}
	qx, qy, err := coPoint(request.Q1)
	if err != nil {
		return response, err
	}
	c := sm2.P256()
	n := c.Params().N
	inverse := new(big.Int).ModInverse(d, n)
	defer inverse.SetInt64(0)
	for attempt := 0; attempt < 128; attempt++ {
		nonce, err := coRandom()
		if err != nil {
			return response, err
		}
		kx, ky := c.ScalarBaseMult(nonce)
		k := new(big.Int).SetBytes(nonce)
		clear(nonce)
		x, y := c.Add(qx, qy, kx, ky)
		if !c.IsOnCurve(x, y) {
			k.SetInt64(0)
			continue
		}
		r := new(big.Int).Mod(new(big.Int).Add(new(big.Int).SetBytes(request.Hash), x), n)
		sum := new(big.Int).Add(r, k)
		k.SetInt64(0)
		if r.Sign() == 0 || sum.Cmp(n) == 0 {
			sum.SetInt64(0)
			continue
		}
		s2 := new(big.Int).Mod(new(big.Int).Mul(inverse, sum), n)
		sum.SetInt64(0)
		response = coSignResponse{R: r.FillBytes(make([]byte, 32)), S2: s2.FillBytes(make([]byte, 32))}
		s2.SetInt64(0)
		return response, nil
	}
	return response, errors.New("协同签名随机数重试次数超限")
}
func (state *coSignState) Finish(response coSignResponse) ([]byte, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.used {
		return nil, errors.New("协同签名状态已使用或取消")
	}
	defer state.clear()
	r, err := coScalar(response.R)
	if err != nil {
		return nil, err
	}
	// The mobile blind protocol can legitimately produce s2=0. It is an
	// intermediate value, not a private scalar or the final signature s.
	if len(response.S2) != 32 {
		return nil, errors.New("s2必须为32字节")
	}
	s2 := new(big.Int).SetBytes(response.S2)
	if s2.Cmp(sm2.P256().Params().N) >= 0 {
		return nil, errors.New("s2超出范围")
	}
	defer s2.SetInt64(0)
	n := sm2.P256().Params().N
	d, _ := coScalar(state.share)
	defer d.SetInt64(0)
	k := new(big.Int).SetBytes(state.nonce)
	defer k.SetInt64(0)
	sum := new(big.Int).Add(k, s2)
	defer sum.SetInt64(0)
	if sum.Cmp(n) == 0 {
		return nil, errors.New("需要重新发起签名")
	}
	inverse := new(big.Int).ModInverse(d, n)
	defer inverse.SetInt64(0)
	s := new(big.Int).Mod(new(big.Int).Sub(new(big.Int).Mul(inverse, sum), r), n)
	if s.Sign() == 0 {
		return nil, errors.New("需要重新发起签名")
	}
	sig, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		return nil, err
	}
	x, y, _ := coPoint(state.public)
	if !sm2.VerifyASN1WithSM2(&ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}, state.identity, state.message, sig) {
		return nil, errors.New("协同签名最终验签失败")
	}
	return sig, nil
}
