package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"github.com/emmansun/gmsm/sm4"
	"github.com/emmansun/gmsm/sm9"
	"time"
)

var sm9EnvelopeOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, 4, 3}
var sm9AuthEnvelopeOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, 4, 8}
var sm9WrapOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302, 4}

// B.2 of 47471 shows the older .503.0 label with a KeyBlob1. Accept that
// combination on input only; new KeyBlob1 output uses 33560-2026's .302.4.
var sm9LegacyWrapOID = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 503, 0}
var sm4CBCOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 104, 2}

func handleSM9Envelope2026(req request) (map[string]any, error) {
	if req.ParameterSet != "sm9-envelope-CBC" && req.ParameterSet != "sm9-envelope-GCM" && req.ParameterSet != "sm9-envelope-CCM" {
		return nil, fmt.Errorf("不支持的SM9信封格式")
	}
	uid, err := decode(req.Identity, "接收者标识")
	if err != nil {
		return nil, err
	}
	if req.Command == "sm9Encrypt" {
		masterDER, err := decode(req.MasterPublic, "SM9加密主公钥")
		if err != nil {
			return nil, err
		}
		master, err := observedUnmarshalEncryptMasterPublicKeyASN1(masterDER, req.observer)
		if err != nil {
			return nil, err
		}
		identifier, err := defaultSM9Identifier2026(uid, time.Now())
		if err != nil {
			return nil, err
		}
		plain, err := base64.StdEncoding.DecodeString(req.Input)
		if err != nil {
			return nil, err
		}
		var sealed []byte
		if req.ParameterSet == "sm9-envelope-CBC" {
			sealed, err = createSM9Envelope2026(plain, identifier, master)
		} else {
			sealed, err = createSM9AuthEnvelope2026(plain, identifier, master, req.ParameterSet[len("sm9-envelope-"):])
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"ciphertext": encoded(sealed)}, nil
	}
	if req.Command != "sm9Decrypt" {
		return nil, fmt.Errorf("不支持的SM9信封操作")
	}
	privateDER, err := decode(req.UserPrivate, "SM9用户加密私钥")
	if err != nil {
		return nil, err
	}
	user, err := observedUnmarshalEncryptPrivateKeyASN1(privateDER, req.observer)
	if err != nil {
		return nil, err
	}
	sealed, err := decode(req.Ciphertext, "SM9信封")
	if err != nil {
		return nil, err
	}
	var outer auth2026Wrapper
	rest, err := asn1.Unmarshal(sealed, &outer)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("信封编码错误")
	}
	var plain []byte
	authenticated := false
	if outer.Type.Equal(sm9EnvelopeOID2026) {
		plain, err = openSM9Envelope2026(sealed, uid, user)
	} else if outer.Type.Equal(sm9AuthEnvelopeOID2026) {
		plain, err = openSM9AuthEnvelope2026(sealed, uid, user)
		authenticated = err == nil
	} else {
		return nil, fmt.Errorf("不是SM9数字信封或鉴别信封")
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"plaintext": encoded(plain), "authenticated": authenticated}, nil
}

type sm9Recipient2026 struct {
	Version      int
	Identifier   asn1.RawValue
	Algorithm    pkix.AlgorithmIdentifier
	EncryptedKey asn1.RawValue
}

// SM9 tags differ from the SM2 EncryptedContentInfo: ciphertext is [2].
type sm9EncryptedContent2026 struct {
	Type      asn1.ObjectIdentifier
	Algorithm pkix.AlgorithmIdentifier
	Shared1   []byte `asn1:"optional,tag:0"`
	Shared2   []byte `asn1:"optional,tag:1"`
	Encrypted []byte `asn1:"optional,tag:2"`
}
type sm9Envelope2026 struct {
	Version     int
	Recipients  []sm9Recipient2026 `asn1:"set"`
	Content     sm9EncryptedContent2026
	Unprotected []auth2026Attribute `asn1:"optional,tag:1,set"`
}

type sm9AuthEnvelope2026 struct {
	Version         int
	Recipients      []sm9Recipient2026 `asn1:"set"`
	Content         sm9EncryptedContent2026
	Attributes      []auth2026Attribute `asn1:"optional,tag:0,set"`
	MAC             []byte
	Unauthenticated []auth2026Attribute `asn1:"optional,tag:1,set"`
}

func createSM9AuthEnvelope2026(content, identifierDER []byte, master *sm9.EncryptMasterPublicKey, mode string) ([]byte, error) {
	oid := sm4GCMOID2026
	if mode == "CCM" {
		oid = sm4CCMOID2026
	} else if mode != "GCM" {
		return nil, fmt.Errorf("鉴别模式需GCM或CCM")
	}
	recipient, key, err := sm9WrapRecipient2026(identifierDER, master)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	nonce := make([]byte, 12)
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	p := auth2026Parameters{Nonce: nonce, TagLength: 16}
	aead, err := auth2026AEAD(key, oid, p)
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(p)
	if err != nil {
		return nil, err
	}
	contentType, err := asn1.Marshal(sm9DataOID2026)
	if err != nil {
		return nil, err
	}
	attributes := []auth2026Attribute{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}, Values: []asn1.RawValue{{FullBytes: contentType}}}}
	aad, err := asn1.MarshalWithParams(attributes, "set")
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonce, content, aad)
	body := sm9AuthEnvelope2026{Version: 2, Recipients: []sm9Recipient2026{recipient}, Content: sm9EncryptedContent2026{Type: sm9DataOID2026, Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: params}}, Encrypted: sealed[:len(sealed)-16]}, Attributes: attributes, MAC: sealed[len(sealed)-16:]}
	inner, err := asn1.Marshal(body)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(auth2026Wrapper{Type: sm9AuthEnvelopeOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
}

func openSM9AuthEnvelope2026(der, uid []byte, user *sm9.EncryptPrivateKey) ([]byte, error) {
	var outer auth2026Wrapper
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || !outer.Type.Equal(sm9AuthEnvelopeOID2026) || outer.Content.Class != 2 || outer.Content.Tag != 0 || !outer.Content.IsCompound {
		return nil, fmt.Errorf("不是完整SM9鉴别信封")
	}
	canonical, err := asn1.Marshal(outer)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, fmt.Errorf("鉴别信封外层编码错误")
	}
	var body sm9AuthEnvelope2026
	rest, err = asn1.Unmarshal(outer.Content.Bytes, &body)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("鉴别信封结构错误")
	}
	canonical, err = asn1.Marshal(body)
	if err != nil || !bytes.Equal(canonical, outer.Content.Bytes) {
		return nil, fmt.Errorf("鉴别信封存在多余或非DER字段")
	}
	if body.Version != 2 || len(body.Recipients) == 0 || !body.Content.Type.Equal(sm9DataOID2026) {
		return nil, fmt.Errorf("鉴别信封版本、接收者或内容错误")
	}
	var p auth2026Parameters
	rest, err = asn1.Unmarshal(body.Content.Algorithm.Parameters.FullBytes, &p)
	if err != nil || len(rest) != 0 || len(body.MAC) != p.TagLength {
		return nil, fmt.Errorf("鉴别参数或MAC长度错误")
	}
	canonical, err = asn1.Marshal(p)
	if err != nil || !bytes.Equal(canonical, body.Content.Algorithm.Parameters.FullBytes) {
		return nil, fmt.Errorf("鉴别参数存在多余字段")
	}
	key, err := sm9UnwrapRecipient2026(body.Recipients, uid, user)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := auth2026AEAD(key, body.Content.Algorithm.Algorithm, p)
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
	plain, err := aead.Open(nil, p.Nonce, append(append([]byte{}, body.Content.Encrypted...), body.MAC...), aad)
	if err != nil {
		return nil, fmt.Errorf("SM9鉴别信封验证失败，未输出原文")
	}
	return plain, nil
}

func sm9WrapRecipient2026(identifierDER []byte, master *sm9.EncryptMasterPublicKey) (sm9Recipient2026, []byte, error) {
	var recipient sm9Recipient2026
	if master == nil {
		return recipient, nil, fmt.Errorf("缺少SM9加密主公钥")
	}
	rest, err := asn1.Unmarshal(identifierDER, &recipient.Identifier)
	if err != nil || len(rest) != 0 {
		return recipient, nil, fmt.Errorf("接收者标识编码错误")
	}
	uid, err := sm9IdentifierData2026(recipient.Identifier)
	if err != nil {
		return recipient, nil, err
	}
	key, capsule, err := sm9.WrapKey(rand.Reader, master, uid, 3, 16)
	if err != nil {
		return recipient, nil, err
	}
	encoded, err := asn1.Marshal(asn1.BitString{Bytes: capsule, BitLength: len(capsule) * 8})
	if err != nil {
		clear(key)
		return recipient, nil, err
	}
	recipient.Version = 2
	recipient.Algorithm = pkix.AlgorithmIdentifier{Algorithm: sm9WrapOID2026}
	recipient.EncryptedKey = asn1.RawValue{FullBytes: encoded}
	return recipient, key, nil
}

func sm9UnwrapRecipient2026(recipients []sm9Recipient2026, uid []byte, user *sm9.EncryptPrivateKey) ([]byte, error) {
	if user == nil || len(uid) == 0 {
		return nil, fmt.Errorf("缺少接收者标识或SM9用户私钥")
	}
	var selected *sm9Recipient2026
	for i := range recipients {
		r := &recipients[i]
		if r.Version != 2 {
			return nil, fmt.Errorf("SM9接收者版本错误")
		}
		identity, err := sm9IdentifierData2026(r.Identifier)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(identity, uid) {
			if selected != nil {
				return nil, fmt.Errorf("接收者标识重复，无法唯一选择")
			}
			selected = r
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("信封中没有此接收者")
	}
	if selected.EncryptedKey.Tag == 16 && selected.EncryptedKey.Class == 0 {
		return sm9DecryptContentKey2026(*selected, uid, user)
	}
	if (!selected.Algorithm.Algorithm.Equal(sm9WrapOID2026) && !selected.Algorithm.Algorithm.Equal(sm9LegacyWrapOID)) || len(selected.Algorithm.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("当前信封密钥需使用SM9密钥封装")
	}
	var capsule asn1.BitString
	rest, err := asn1.Unmarshal(selected.EncryptedKey.FullBytes, &capsule)
	if err != nil || len(rest) != 0 || capsule.BitLength != 520 || len(capsule.Bytes) != 65 || capsule.Bytes[0] != 4 {
		return nil, fmt.Errorf("SM9封装点格式错误")
	}
	return sm9.UnwrapKey(user, uid, capsule.Bytes, 16)
}

func sm9DecryptContentKey2026(recipient sm9Recipient2026, uid []byte, user *sm9.EncryptPrivateKey) ([]byte, error) {
	var encrypted struct {
		Type int
		C1   asn1.BitString
		C3   []byte
		C2   []byte
	}
	rest, err := asn1.Unmarshal(recipient.EncryptedKey.FullBytes, &encrypted)
	if err != nil || len(rest) != 0 || encrypted.C1.BitLength != 520 || len(encrypted.C1.Bytes) != 65 || encrypted.C1.Bytes[0] != 4 || len(encrypted.C3) != 32 {
		return nil, fmt.Errorf("SM9Cipher密钥结构错误")
	}
	canonical, err := asn1.Marshal(encrypted)
	if err != nil || !bytes.Equal(canonical, recipient.EncryptedKey.FullBytes) {
		return nil, fmt.Errorf("SM9Cipher存在多余字段")
	}
	oidSuffix, ok := map[int]int{0: 0, 1: 1, 2: 2, 8: 3, 4: 4}[encrypted.Type]
	if !ok {
		return nil, fmt.Errorf("SM9Cipher加密方式不支持")
	}
	generic := asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302, 3}
	combined := asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 503, oidSuffix}
	if (!recipient.Algorithm.Algorithm.Equal(generic) && !recipient.Algorithm.Algorithm.Equal(combined)) || len(recipient.Algorithm.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("SM9Cipher算法标识与加密方式不一致")
	}
	key, err := sm9.DecryptASN1(user, uid, recipient.EncryptedKey.FullBytes)
	if err != nil {
		return nil, fmt.Errorf("SM9内容密钥解密或C3验证失败")
	}
	if len(key) != 16 {
		clear(key)
		return nil, fmt.Errorf("SM4内容密钥需16字节")
	}
	return key, nil
}

func createSM9Envelope2026(content, identifierDER []byte, master *sm9.EncryptMasterPublicKey) ([]byte, error) {
	recipient, key, err := sm9WrapRecipient2026(identifierDER, master)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	iv := make([]byte, 16)
	if _, err = rand.Read(iv); err != nil {
		return nil, err
	}
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padding := 16 - len(content)%16
	padded := append(append([]byte{}, content...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	defer clear(padded)
	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, padded)
	params, err := asn1.Marshal(iv)
	if err != nil {
		return nil, err
	}
	body := sm9Envelope2026{Version: 2, Recipients: []sm9Recipient2026{recipient}, Content: sm9EncryptedContent2026{Type: sm9DataOID2026, Algorithm: pkix.AlgorithmIdentifier{Algorithm: sm4CBCOID2026, Parameters: asn1.RawValue{FullBytes: params}}, Encrypted: encrypted}}
	inner, err := asn1.Marshal(body)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(auth2026Wrapper{Type: sm9EnvelopeOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
}

// CBC EnvelopedData provides encryption, not authenticated integrity.
// A successful decode must never be reported as signature/authentication trust.
func openSM9Envelope2026(der, uid []byte, user *sm9.EncryptPrivateKey) ([]byte, error) {
	var outer auth2026Wrapper
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || !outer.Type.Equal(sm9EnvelopeOID2026) || outer.Content.Class != 2 || outer.Content.Tag != 0 || !outer.Content.IsCompound {
		return nil, fmt.Errorf("不是完整SM9数字信封")
	}
	canonical, err := asn1.Marshal(outer)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, fmt.Errorf("信封外层编码错误")
	}
	var body sm9Envelope2026
	rest, err = asn1.Unmarshal(outer.Content.Bytes, &body)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("信封结构错误")
	}
	canonical, err = asn1.Marshal(body)
	if err != nil || !bytes.Equal(canonical, outer.Content.Bytes) {
		return nil, fmt.Errorf("信封存在多余或非DER字段")
	}
	if body.Version != 2 || len(body.Recipients) == 0 || !body.Content.Type.Equal(sm9DataOID2026) || !body.Content.Algorithm.Algorithm.Equal(sm4CBCOID2026) {
		return nil, fmt.Errorf("当前支持版本2的Data/SM4-CBC数字信封")
	}
	var iv []byte
	rest, err = asn1.Unmarshal(body.Content.Algorithm.Parameters.FullBytes, &iv)
	if err != nil || len(rest) != 0 || len(iv) != 16 {
		return nil, fmt.Errorf("SM4-CBC IV需16字节")
	}
	encrypted := body.Content.Encrypted
	if len(encrypted) == 0 || len(encrypted)%16 != 0 {
		return nil, fmt.Errorf("SM4-CBC密文长度错误")
	}
	key, err := sm9UnwrapRecipient2026(body.Recipients, uid, user)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(encrypted))
	defer clear(plain)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, encrypted)
	n := int(plain[len(plain)-1])
	if n < 1 || n > 16 {
		return nil, fmt.Errorf("信封解密或填充错误")
	}
	for _, b := range plain[len(plain)-n:] {
		if int(b) != n {
			return nil, fmt.Errorf("信封解密或填充错误")
		}
	}
	return append([]byte{}, plain[:len(plain)-n]...), nil
}
