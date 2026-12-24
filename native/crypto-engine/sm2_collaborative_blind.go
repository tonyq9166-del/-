package main

// Mobile/cloud consultation draft 7.4. Only Q2, r1 and s2 cross roles.
import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"math/big"
	"sync"

	"github.com/emmansun/gmsm/sm2"
)

type coBlindPeerState struct {
	mu           sync.Mutex
	used         bool
	share, nonce []byte
}

func (s *coBlindPeerState) clear() {
	clear(s.share)
	clear(s.nonce)
	s.share = nil
	s.nonce = nil
	s.used = true
}
func (s *coBlindPeerState) Cancel() { s.mu.Lock(); defer s.mu.Unlock(); s.clear() }
func coBlindStart(share []byte) (*coBlindPeerState, []byte, error) {
	d, err := coScalar(share)
	if err != nil {
		return nil, nil, err
	}
	d.SetInt64(0)
	nonce, err := coRandom()
	if err != nil {
		return nil, nil, err
	}
	x, y := sm2.P256().ScalarBaseMult(nonce)
	return &coBlindPeerState{share: append([]byte(nil), share...), nonce: nonce}, elliptic.Marshal(sm2.P256(), x, y), nil
}
func (s *coBlindPeerState) Respond(r1Bytes []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used {
		return nil, errors.New("盲签名协作状态已使用或取消")
	}
	defer s.clear()
	r1, err := coScalar(r1Bytes)
	if err != nil {
		return nil, err
	}
	defer r1.SetInt64(0)
	d, _ := coScalar(s.share)
	defer d.SetInt64(0)
	k := new(big.Int).SetBytes(s.nonce)
	defer k.SetInt64(0)
	n := sm2.P256().Params().N
	inverse := new(big.Int).ModInverse(d, n)
	defer inverse.SetInt64(0)
	value := new(big.Int).Mod(new(big.Int).Mul(inverse, new(big.Int).Add(k, r1)), n)
	defer value.SetInt64(0)
	return value.FillBytes(make([]byte, 32)), nil
}

type coBlindSignState struct {
	signer *coSignState
	r      []byte
}

func (s *coBlindSignState) Cancel() { s.signer.Cancel() }
func (s *coBlindSignState) Finish(s2 []byte) ([]byte, error) {
	return s.signer.Finish(coSignResponse{R: s.r, S2: s2})
}
func coBlindBegin(share, peer, q2, message, identity []byte) (*coBlindSignState, []byte, error) {
	if len(message) > 16*1024*1024 || len(identity) > 8191 {
		return nil, nil, errors.New("消息或用户标识超限")
	}
	public, err := coAggregate(share, peer)
	if err != nil {
		return nil, nil, err
	}
	c := sm2.P256()
	n := c.Params().N
	ax, ay, _ := coPoint(public)
	hash, err := sm2.CalculateSM2Hash(&ecdsa.PublicKey{Curve: c, X: ax, Y: ay}, message, identity)
	if err != nil {
		return nil, nil, err
	}
	qx, qy, err := coPoint(q2)
	if err != nil {
		return nil, nil, err
	}
	px, py, _ := coPoint(peer)
	for attempt := 0; attempt < 128; attempt++ {
		k1, err := coRandom()
		if err != nil {
			return nil, nil, err
		}
		k3, err := coRandom()
		if err != nil {
			clear(k1)
			return nil, nil, err
		}
		x, y := c.ScalarMult(px, py, k1)
		x, y = c.Add(x, y, qx, qy)
		tx, ty := c.ScalarBaseMult(k3)
		x, y = c.Add(x, y, tx, ty)
		if !c.IsOnCurve(x, y) {
			clear(k1)
			clear(k3)
			continue
		}
		r := new(big.Int).Mod(new(big.Int).Add(new(big.Int).SetBytes(hash), x), n)
		third := new(big.Int).SetBytes(k3)
		clear(k3)
		r1 := new(big.Int).Add(r, third)
		third.SetInt64(0)
		if r.Sign() == 0 || r1.Cmp(n) == 0 {
			clear(k1)
			continue
		}
		r1.Mod(r1, n)
		state := &coSignState{share: append([]byte(nil), share...), nonce: k1, public: public, message: append([]byte(nil), message...), identity: append([]byte(nil), identity...)}
		return &coBlindSignState{signer: state, r: r.FillBytes(make([]byte, 32))}, r1.FillBytes(make([]byte, 32)), nil
	}
	return nil, nil, errors.New("盲签名随机数重试次数超限")
}
