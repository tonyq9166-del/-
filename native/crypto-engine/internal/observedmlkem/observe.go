// Copyright 2026 Offline Crypto Toolbox contributors. See LICENSE for the
// underlying Go reference implementation and UPSTREAM.json for exact provenance.
package observedmlkem

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"github.com/emmansun/gmsm/observer"
)

func fipsSelfTest() {} // Go-private FIPS module status is not claimed by this copy.
func randomRead(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
}
func emit(o observer.Observer, title, formula string, values ...observer.Value) {
	observer.Emit(o, observer.Step{Title: title, Formula: formula, Principle: "本次实际ML-KEM生产计算的只读采样，采用Go go1.26.8的FIPS203参考算法；仅首个多项式及每层首个蝶形展开，其余完整计算。不是另算的教学副本或FIPS模块认证。", Values: values})
}
func u16Bytes(v ...uint16) []byte {
	b := make([]byte, len(v)*2)
	for i, x := range v {
		binary.BigEndian.PutUint16(b[i*2:], x)
	}
	return b
}
func polyBytes[P ~[n]fieldElement](p P) []byte {
	b := make([]byte, n*2)
	for i, x := range p {
		binary.BigEndian.PutUint16(b[i*2:], uint16(x))
	}
	return b
}
func sampleNTTObserved(seed []byte, i, j byte, o observer.Observer) nttElement {
	p := sampleNTT(seed, i, j)
	if o != nil && i == 0 && j == 0 {
		emit(o, "ML-KEM 实际A[0,0]拒绝采样", "A_hat[i,j]=SampleNTT(SHAKE128(rho||j||i)); 仅接纳小于3329的12位候选", observer.Bytes("实际rho", seed), observer.Bytes("实际i/j", []byte{i, j}), observer.Bytes("实际256个模q系数（大端16位数值）", polyBytes(p)))
	}
	return p
}
func samplePolyCBDObserved(seed []byte, index byte, o observer.Observer) ringElement {
	p := samplePolyCBD(seed, index)
	if o != nil {
		emit(o, "ML-KEM 实际CBD噪声采样", "B=SHAKE256(seed||counter,128); f_i=(b4i+b4i+1)−(b4i+2+b4i+3) mod3329", observer.Bytes("实际seed", seed), observer.Bytes("实际计数器", []byte{index}), observer.Bytes("实际256个噪声系数（大端16位数值）", polyBytes(p)))
	}
	return p
}
func NewDecapsulationKey768WithObserver(seed []byte, o observer.Observer) (*DecapsulationKey768, error) {
	if seed == nil {
		seed = make([]byte, 64)
		randomRead(seed)
	}
	dk := &DecapsulationKey768{encryptionKey: encryptionKey{observer: o}, decryptionKey: decryptionKey{observer: o}}
	return newKeyFromSeed(dk, seed)
}
func NewDecapsulationKey1024WithObserver(seed []byte, o observer.Observer) (*DecapsulationKey1024, error) {
	if seed == nil {
		seed = make([]byte, 64)
		randomRead(seed)
	}
	dk := &DecapsulationKey1024{encryptionKey1024: encryptionKey1024{observer: o}, decryptionKey1024: decryptionKey1024{observer: o}}
	return newKeyFromSeed1024(dk, seed)
}
func NewEncapsulationKey768WithObserver(raw []byte, o observer.Observer) (*EncapsulationKey768, error) {
	if len(raw) != EncapsulationKeySize768 {
		return nil, errors.New("mlkem: invalid encapsulation key length")
	}
	return parseEK(&EncapsulationKey768{encryptionKey: encryptionKey{observer: o}}, raw)
}
func NewEncapsulationKey1024WithObserver(raw []byte, o observer.Observer) (*EncapsulationKey1024, error) {
	if len(raw) != EncapsulationKeySize1024 {
		return nil, errors.New("mlkem: invalid encapsulation key length")
	}
	return parseEK1024(&EncapsulationKey1024{encryptionKey1024: encryptionKey1024{observer: o}}, raw)
}
