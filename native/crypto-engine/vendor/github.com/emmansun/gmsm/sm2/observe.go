// Copyright 2026 Offline Crypto Toolbox contributors.
// Request-local read-only observation extension. Original gmsm MIT license applies.
package sm2

import "github.com/emmansun/gmsm/observer"

// WithObserver creates a new operation instance without copying sync.Once or
// sharing an observer with the original key. Curve and key values are immutable
// during signing/decryption; cached inverse state starts independent.
func (priv *PrivateKey) WithObserver(o observer.Observer) *PrivateKey {
	if priv == nil {
		return nil
	}
	return &PrivateKey{PrivateKey: priv.PrivateKey, operationObserver: o}
}

func (ke *KeyExchange) observeTemporary() {
	if ke.operationObserver == nil {
		return
	}
	observer.Emit(ke.operationObserver, observer.Step{Title: "SM2实际协商临时值", Formula: "R=[r]G", Principle: "当前角色原执行采样的r和实际临时公钥；默认未开启观察不额外计算。", Values: []observer.Value{observer.Bytes("实际r", ke.r.Bytes()), observer.Bytes("实际Rx", bigIntToBytes(ke.privateKey, ke.secret.X)), observer.Bytes("实际Ry", bigIntToBytes(ke.privateKey, ke.secret.Y))}})
}
