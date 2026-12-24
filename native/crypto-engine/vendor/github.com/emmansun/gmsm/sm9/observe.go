package sm9

import (
	"github.com/emmansun/gmsm/observer"
	"io"
)

func (p *SignMasterPublicKey) WithObserver(o observer.Observer) *SignMasterPublicKey {
	if p == nil || o == nil {
		return p
	}
	c := *p
	c.internal = p.internal.WithObserver(o)
	return &c
}
func (p *EncryptMasterPublicKey) WithObserver(o observer.Observer) *EncryptMasterPublicKey {
	if p == nil || o == nil {
		return p
	}
	c := *p
	c.internal = p.internal.WithObserver(o)
	return &c
}
func (p *SignMasterPrivateKey) WithObserver(o observer.Observer) *SignMasterPrivateKey {
	if p == nil || o == nil {
		return p
	}
	c := *p
	c.internal = p.internal.WithObserver(o)
	c.publicKey = p.publicKey.WithObserver(o)
	return &c
}
func (p *EncryptMasterPrivateKey) WithObserver(o observer.Observer) *EncryptMasterPrivateKey {
	if p == nil || o == nil {
		return p
	}
	c := *p
	c.internal = p.internal.WithObserver(o)
	c.publicKey = p.publicKey.WithObserver(o)
	return &c
}
func (p *SignPrivateKey) WithObserver(o observer.Observer) *SignPrivateKey {
	if p == nil || o == nil {
		return p
	}
	c := *p
	c.internal = p.internal.WithObserver(o)
	return &c
}
func (p *EncryptPrivateKey) WithObserver(o observer.Observer) *EncryptPrivateKey {
	if p == nil || o == nil {
		return p
	}
	c := *p
	c.internal = p.internal.WithObserver(o)
	return &c
}

func GenerateSignMasterKeyWithObserver(rand io.Reader, o observer.Observer) (*SignMasterPrivateKey, error) {
	p, err := GenerateSignMasterKey(rand)
	if err == nil && o != nil {
		observer.Emit(o, observer.Step{Title: "SM9 实际签名主密钥生成", Formula: "Ppub-s=[ks]P2", Principle: "同一次原生密钥生成返回的真实主标量和公钥点，未再次抽取随机数或派生演示密钥。", Values: []observer.Value{observer.Bytes("ks", p.privateKey), observer.Bytes("Ppub-s", p.publicKey.publicKey)}})
	}
	if err != nil {
		return nil, err
	}
	return p.WithObserver(o), nil
}
func GenerateEncryptMasterKeyWithObserver(rand io.Reader, o observer.Observer) (*EncryptMasterPrivateKey, error) {
	p, err := GenerateEncryptMasterKey(rand)
	if err == nil && o != nil {
		observer.Emit(o, observer.Step{Title: "SM9 实际加密主密钥生成", Formula: "Ppub-e=[ke]P1", Principle: "同一次原生密钥生成返回的真实主标量和公钥点，未再次抽取随机数或派生演示密钥。", Values: []observer.Value{observer.Bytes("ke", p.privateKey), observer.Bytes("Ppub-e", p.publicKey.publicKey)}})
	}
	if err != nil {
		return nil, err
	}
	return p.WithObserver(o), nil
}
