package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"

	gmcipher "github.com/emmansun/gmsm/cipher"
	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm4"
	"github.com/emmansun/gmsm/smx509"
)

var sm2AuthOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, 2, 11}
var sm4GCMOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 104, 10}
var sm4CCMOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 104, 11}

type auth2026Identity struct {
	Issuer asn1.RawValue
	Serial *big.Int
}
type auth2026Recipient struct {
	Version   int
	Identity  auth2026Identity
	Algorithm pkix.AlgorithmIdentifier
	Key       []byte
}
type auth2026Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}
type auth2026Content struct {
	Type      asn1.ObjectIdentifier
	Algorithm pkix.AlgorithmIdentifier
	Encrypted []byte `asn1:"optional,tag:0"`
	Shared1   []byte `asn1:"optional,tag:1"`
	Shared2   []byte `asn1:"optional,tag:2"`
}
type auth2026Body struct {
	Version         int
	Recipients      []auth2026Recipient `asn1:"set"`
	Content         auth2026Content
	Attributes      []auth2026Attribute `asn1:"optional,tag:0,set"`
	MAC             []byte
	Unauthenticated []auth2026Attribute `asn1:"optional,tag:1,set"`
}
type auth2026Wrapper struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue
}
type auth2026Parameters struct {
	Nonce     []byte
	TagLength int
}

func auth2026AEAD(key []byte, oid asn1.ObjectIdentifier, p auth2026Parameters) (cipher.AEAD, error) {
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if oid.Equal(sm4CCMOID2026) {
		return gmcipher.NewCCMWithNonceAndTagSize(block, len(p.Nonce), p.TagLength)
	}
	if !oid.Equal(sm4GCMOID2026) {
		return nil, fmt.Errorf("不支持的2026鉴别加密算法OID: %s", oid)
	}
	if len(p.Nonce) == 12 {
		return cipher.NewGCMWithTagSize(block, p.TagLength)
	}
	if p.TagLength == 16 && len(p.Nonce) > 0 {
		return cipher.NewGCMWithNonceSize(block, len(p.Nonce))
	}
	return nil, fmt.Errorf("此GCM nonce/tag组合尚不支持")
}

func sealSM2Auth2026(content []byte, cert *smx509.Certificate, mode string, withAttributes bool) ([]byte, error) {
	return sealSM2Auth2026Observed(content, cert, mode, withAttributes, nil)
}
func sealSM2Auth2026Observed(content []byte, cert *smx509.Certificate, mode string, withAttributes bool, observe observer.Observer) ([]byte, error) {
	if cert == nil || !sm2.IsSM2PublicKey(cert.PublicKey) {
		return nil, fmt.Errorf("需要SM2接收者证书")
	}
	oid := sm4GCMOID2026
	if mode == "CCM" {
		oid = sm4CCMOID2026
	} else if mode != "GCM" {
		return nil, fmt.Errorf("仅支持GCM或CCM")
	}
	key := make([]byte, 16)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	p := auth2026Parameters{Nonce: make([]byte, 12), TagLength: 16}
	if _, err := rand.Read(p.Nonce); err != nil {
		return nil, err
	}
	aead, err := auth2026AEAD(key, oid, p)
	if err != nil {
		return nil, err
	}
	wrapped, err := sm2.EncryptASN1WithObserver(rand.Reader, cert.PublicKey.(*ecdsa.PublicKey), key, observe)
	if err != nil {
		return nil, err
	}
	parameters, err := asn1.Marshal(p)
	if err != nil {
		return nil, err
	}
	body := auth2026Body{Version: 1, Recipients: []auth2026Recipient{{Version: 1, Identity: auth2026Identity{Issuer: asn1.RawValue{FullBytes: cert.RawIssuer}, Serial: cert.SerialNumber}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDKeyEncryptionAlgorithmSM2}, Key: wrapped}}, Content: auth2026Content{Type: pkcs7.SM2OIDData, Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: parameters}}}}
	var aad []byte
	if withAttributes {
		value, err := asn1.Marshal(pkcs7.SM2OIDData)
		if err != nil {
			return nil, err
		}
		body.Attributes = []auth2026Attribute{{Type: pkcs7.OIDAttributeContentType, Values: []asn1.RawValue{{FullBytes: value}}}}
		aad, err = asn1.MarshalWithParams(body.Attributes, "set")
		if err != nil {
			return nil, err
		}
	}
	encrypted := aead.Seal(nil, p.Nonce, content, aad)
	body.Content.Encrypted = encrypted[:len(encrypted)-p.TagLength]
	body.MAC = encrypted[len(encrypted)-p.TagLength:]
	observeSM2AuthAEAD(observe, "SM2实际鉴别信封加密", key, p.Nonce, aad, content, body.Content.Encrypted, body.MAC, "本次已生成标签；尚未执行解密认证")
	inner, err := asn1.Marshal(body)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(auth2026Wrapper{Type: sm2AuthOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
}

func openSM2Auth2026(der []byte, cert *smx509.Certificate, key *sm2.PrivateKey) ([]byte, error) {
	return openSM2Auth2026Observed(der, cert, key, nil)
}
func openSM2Auth2026Observed(der []byte, cert *smx509.Certificate, key *sm2.PrivateKey, observe observer.Observer) ([]byte, error) {
	if cert == nil || key == nil {
		return nil, fmt.Errorf("缺少接收者证书或SM2私钥")
	}
	if _, err := cmsSigningDigest(cert, key); err != nil {
		return nil, err
	}
	var outer auth2026Wrapper
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || !outer.Type.Equal(sm2AuthOID2026) || outer.Content.Class != 2 || outer.Content.Tag != 0 || !outer.Content.IsCompound {
		return nil, fmt.Errorf("不是完整2026鉴别信封DER")
	}
	var body auth2026Body
	outerDER, marshalErr := asn1.Marshal(outer)
	if marshalErr != nil || !bytes.Equal(outerDER, der) {
		return nil, fmt.Errorf("鉴别信封包装存在多余字段")
	}
	rest, err = asn1.Unmarshal(outer.Content.Bytes, &body)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("鉴别信封正文错误")
	}
	canonical, err := asn1.Marshal(body)
	if err != nil || !bytes.Equal(canonical, outer.Content.Bytes) {
		return nil, fmt.Errorf("鉴别信封存在非规范或多余字段")
	}
	if body.Version != 1 || len(body.Recipients) == 0 {
		return nil, fmt.Errorf("鉴别信封版本或接收者集合错误")
	}
	if !body.Content.Type.Equal(pkcs7.SM2OIDData) {
		return nil, fmt.Errorf("当前解密仅支持Data内容")
	}
	var selected *auth2026Recipient
	for i := range body.Recipients {
		r := &body.Recipients[i]
		if r.Version != 1 || !r.Algorithm.Algorithm.Equal(pkcs7.OIDKeyEncryptionAlgorithmSM2) {
			return nil, fmt.Errorf("接收者版本或密钥算法错误")
		}
		if r.Identity.Serial != nil && r.Identity.Serial.Cmp(cert.SerialNumber) == 0 && bytes.Equal(r.Identity.Issuer.FullBytes, cert.RawIssuer) {
			if selected != nil {
				return nil, fmt.Errorf("接收者身份重复")
			}
			selected = r
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("信封没有匹配的接收者")
	}
	var p auth2026Parameters
	rest, err = asn1.Unmarshal(body.Content.Algorithm.Parameters.FullBytes, &p)
	if err != nil || len(rest) != 0 || len(body.MAC) != p.TagLength {
		return nil, fmt.Errorf("鉴别加密参数或MAC长度错误")
	}
	parameterDER, err := asn1.Marshal(p)
	if err != nil || !bytes.Equal(parameterDER, body.Content.Algorithm.Parameters.FullBytes) {
		return nil, fmt.Errorf("鉴别加密参数存在多余字段")
	}
	var pending *nativeTrace
	if observe != nil {
		pending = &nativeTrace{}
		key = key.WithObserver(pending.collect)
	}
	cek, err := sm2.Decrypt(key, selected.Key)
	if err != nil {
		return nil, fmt.Errorf("信封密钥解密失败")
	}
	defer clear(cek)
	if len(cek) != 16 {
		return nil, fmt.Errorf("信封密钥长度不是16字节")
	}
	aead, err := auth2026AEAD(cek, body.Content.Algorithm.Algorithm, p)
	if err != nil {
		return nil, err
	}
	var aad []byte
	if body.Attributes != nil {
		aad, err = asn1.MarshalWithParams(body.Attributes, "set")
		if err != nil {
			return nil, err
		}
	}
	sealed := append(append([]byte{}, body.Content.Encrypted...), body.MAC...)
	plaintext, err := aead.Open(nil, p.Nonce, sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("鉴别失败：密文、属性、Nonce或MAC不匹配")
	}
	if pending != nil {
		observeSM2AuthAEAD(pending.collect, "SM2实际鉴别信封确认", cek, p.Nonce, aad, plaintext, body.Content.Encrypted, body.MAC, "本次完整解密认证通过")
		for _, step := range pending.steps {
			observer.Emit(observe, step)
		}
	}
	return plaintext, nil
}
