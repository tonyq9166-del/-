package sm9

import "github.com/emmansun/gmsm/observer"

func emitNative(o observer.Observer, title, formula string, values ...observer.Value) {
	observer.Emit(o, observer.Step{Title: title, Formula: formula, Principle: "中间值来自本次实际SM9运算；字节编码采用原引擎的点/GT序列化。未另算示例或宣称信任链有效。", Values: values})
}

func (p *EncryptMasterPublicKey) Observation() observer.Observer {
	if p == nil {
		return nil
	}
	return p.observer
}

func (p *SignPrivateKey) Observation() observer.Observer {
	if p == nil {
		return nil
	}
	if p.operationObserver != nil {
		return p.operationObserver
	}
	if p.SignMasterPublicKey == nil {
		return nil
	}
	return p.SignMasterPublicKey.observer
}
func (p *EncryptPrivateKey) Observation() observer.Observer {
	if p == nil {
		return nil
	}
	if p.operationObserver != nil {
		return p.operationObserver
	}
	return p.EncryptMasterPublicKey.Observation()
}

// Fresh cache/Once fields prevent an observer from being inherited by another
// operation or copied together with a live synchronization primitive.
func (p *SignMasterPublicKey) WithObserver(o observer.Observer) *SignMasterPublicKey {
	if p == nil || o == nil {
		return p
	}
	return &SignMasterPublicKey{MasterPublicKey: p.MasterPublicKey, q: p.q, observer: o}
}
func (p *EncryptMasterPublicKey) WithObserver(o observer.Observer) *EncryptMasterPublicKey {
	if p == nil || o == nil {
		return p
	}
	return &EncryptMasterPublicKey{MasterPublicKey: p.MasterPublicKey, q: p.q, observer: o}
}
func (p *SignMasterPrivateKey) WithObserver(o observer.Observer) *SignMasterPrivateKey {
	if p == nil || o == nil {
		return p
	}
	return &SignMasterPrivateKey{SignMasterPublicKey: p.SignMasterPublicKey.WithObserver(o), d: p.d}
}
func (p *EncryptMasterPrivateKey) WithObserver(o observer.Observer) *EncryptMasterPrivateKey {
	if p == nil || o == nil {
		return p
	}
	return &EncryptMasterPrivateKey{EncryptMasterPublicKey: p.EncryptMasterPublicKey.WithObserver(o), d: p.d}
}
func (p *SignPrivateKey) WithObserver(o observer.Observer) *SignPrivateKey {
	if p == nil || o == nil {
		return p
	}
	return &SignPrivateKey{operationObserver: o, PrivateKey: p.PrivateKey, d: p.d, SignMasterPublicKey: p.SignMasterPublicKey.WithObserver(o)}
}
func (p *EncryptPrivateKey) WithObserver(o observer.Observer) *EncryptPrivateKey {
	if p == nil || o == nil {
		return p
	}
	return &EncryptPrivateKey{operationObserver: o, PrivateKey: p.PrivateKey, d: p.d, EncryptMasterPublicKey: p.EncryptMasterPublicKey.WithObserver(o)}
}
