package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm9"
)

var sm9SignedOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, 4, 2}
var sm9DataOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, 4, 1}
var sm9SignatureOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302, 1}
var sm9DigestOID2026 = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 401}
var sm9MessageDigestOID2026 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}

type sm9Encap2026 struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"optional,tag:0"`
}

func createSM9Signed2026(content, identifierDER []byte, user *sm9.SignPrivateKey, master *sm9.SignMasterPublicKey, detached, withAttributes bool) ([]byte, error) {
	if user == nil || master == nil {
		return nil, fmt.Errorf("缺少SM9签名私钥或主公钥")
	}
	// A standard private-key BIT STRING need not embed the master public key.
	// Bind a private copy, avoiding mutation of a caller-owned key instance.
	boundUser, err := sm9.UnmarshalSignPrivateKeyRaw(user.Bytes())
	if err != nil {
		return nil, err
	}
	boundUser.SetMasterPublic(master)
	var identifier asn1.RawValue
	rest, err := asn1.Unmarshal(identifierDER, &identifier)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("Identifier编码错误")
	}
	uid, err := sm9IdentifierData2026(identifier)
	if err != nil {
		return nil, err
	}
	signer := sm9Signer2026{Version: 2, Identifier: identifier, Digest: pkix.AlgorithmIdentifier{Algorithm: sm9DigestOID2026}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: sm9SignatureOID2026}}
	input := content
	if withAttributes {
		digest := sm3.Sum(content)
		encoded, err := asn1.Marshal(digest[:])
		if err != nil {
			return nil, err
		}
		signer.Attributes = []auth2026Attribute{{Type: sm9MessageDigestOID2026, Values: []asn1.RawValue{{FullBytes: encoded}}}}
		input, err = asn1.MarshalWithParams(signer.Attributes, "set")
		if err != nil {
			return nil, err
		}
	}
	signature, err := sm9.SignASN1(rand.Reader, boundUser, input)
	if err != nil {
		return nil, err
	}
	if !sm9.VerifyASN1(master, uid, 1, input, signature) {
		return nil, fmt.Errorf("SM9用户私钥、标识与主公钥不匹配")
	}
	if _, err = asn1.Unmarshal(signature, &signer.Signature); err != nil {
		return nil, err
	}
	body := sm9SignedBody2026{Version: 2, Digests: []pkix.AlgorithmIdentifier{signer.Digest}, Content: sm9Encap2026{Type: sm9DataOID2026}, Signers: []sm9Signer2026{signer}}
	if !detached {
		encoded, err := asn1.Marshal(content)
		if err != nil {
			return nil, err
		}
		body.Content.Content = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: encoded}
	}
	inner, err := asn1.Marshal(body)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(auth2026Wrapper{Type: sm9SignedOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
}

// Verifies mathematical signatures using the supplied master key only.
// Embedded parameter publication signatures, revocation and trust are separate.
func verifySM9Signed2026(der, detached []byte, master *sm9.SignMasterPublicKey) (int, error) {
	if master == nil {
		return 0, fmt.Errorf("缺少SM9签名主公钥")
	}
	materials, err := parseSM9Signed2026(der, detached)
	if err != nil {
		return 0, err
	}
	for i, m := range materials {
		if !sm9.VerifyASN1(master, m.IdentityData, 1, m.SignedBytes, m.SignatureDER) {
			return 0, fmt.Errorf("第%d个SM9签名验证失败", i+1)
		}
	}
	return len(materials), nil
}

type sm9Signature2026 struct {
	H []byte
	S asn1.BitString
}
type sm9Signer2026 struct {
	Version    int
	Identifier asn1.RawValue
	Digest     pkix.AlgorithmIdentifier
	Attributes []auth2026Attribute `asn1:"optional,tag:0,set"`
	Algorithm  pkix.AlgorithmIdentifier
	Signature  sm9Signature2026
	Unsigned   []auth2026Attribute `asn1:"optional,tag:1,set"`
}
type sm9SignedBody2026 struct {
	Version          int
	Digests          []pkix.AlgorithmIdentifier `asn1:"set"`
	Content          sm9Encap2026
	PublicParameters asn1.RawValue   `asn1:"optional,tag:0"`
	Revocations      asn1.RawValue   `asn1:"optional,tag:1"`
	Signers          []sm9Signer2026 `asn1:"set"`
}

// Parsing separates exact signed bytes from algorithm verification and trust.
// IdentifierDER is retained; callers must not silently reinterpret it as a UID.
type sm9SignerMaterial2026 struct {
	IdentifierDER []byte
	IdentityData  []byte
	SignedBytes   []byte
	SignatureDER  []byte
}

func sm9IdentifierData2026(raw asn1.RawValue) ([]byte, error) {
	if raw.Class != 0 || raw.Tag != 16 || !raw.IsCompound {
		return nil, fmt.Errorf("SM9 Identifier不是SEQUENCE")
	}
	remaining := raw.Bytes
	var fields []asn1.RawValue
	for len(remaining) > 0 {
		var item asn1.RawValue
		var err error
		remaining, err = asn1.Unmarshal(remaining, &item)
		if err != nil {
			return nil, err
		}
		fields = append(fields, item)
	}
	// GM/T0090 default version may be absent; accept its explicit [0] form
	// and the untagged INTEGER 0 shown in GB/T47471 appendix B.1.
	if len(fields) > 0 && (fields[0].Tag == 2 && fields[0].Class == 0 || fields[0].Class == 2 && fields[0].Tag == 0) {
		encoded := fields[0].FullBytes
		if fields[0].Class == 2 {
			if !fields[0].IsCompound {
				return nil, fmt.Errorf("标识版本编码错误")
			}
			encoded = fields[0].Bytes
		}
		var version int
		rest, err := asn1.Unmarshal(encoded, &version)
		if err != nil || len(rest) != 0 || version != 0 {
			return nil, fmt.Errorf("标识版本错误")
		}
		fields = fields[1:]
	}
	if len(fields) < 4 || fields[0].Class != 0 || fields[0].Tag != 6 || fields[1].Class != 0 || fields[1].Tag != 12 || fields[2].Class != 0 || fields[2].Tag != 4 {
		return nil, fmt.Errorf("标识类型、别名或身份数据缺失")
	}
	var kind asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(fields[0].FullBytes, &kind); err != nil {
		return nil, err
	}
	var alias string
	if _, err := asn1.Unmarshal(fields[1].FullBytes, &alias); err != nil {
		return nil, err
	}
	identity := append([]byte{}, fields[2].Bytes...)
	fields = fields[3:]
	if len(fields) > 0 && fields[0].Class == 2 && fields[0].Tag == 0 {
		encoded, err := sm9IdentifierTaggedValue(fields[0], 2)
		if err != nil {
			return nil, err
		}
		var serial *big.Int
		if rest, err := asn1.Unmarshal(encoded, &serial); err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("标识序列号编码错误")
		}
		fields = fields[1:]
	}
	if len(fields) == 0 || fields[0].Class != 0 || fields[0].Tag != 24 {
		return nil, fmt.Errorf("标识缺少有效期起点")
	}
	var start time.Time
	if _, err := asn1.Unmarshal(fields[0].FullBytes, &start); err != nil {
		return nil, err
	}
	fields = fields[1:]
	if len(fields) > 0 && fields[0].Class == 2 && fields[0].Tag == 1 {
		encoded, err := sm9IdentifierTaggedValue(fields[0], 24)
		if err != nil {
			return nil, err
		}
		var end time.Time
		if rest, err := asn1.Unmarshal(encoded, &end); err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("标识有效期终点编码错误")
		}
		fields = fields[1:]
	}
	if len(fields) > 0 && fields[0].Class == 2 && fields[0].Tag == 2 {
		encoded, err := sm9IdentifierTaggedValue(fields[0], 4)
		if err != nil {
			return nil, err
		}
		var extensions []byte
		if rest, err := asn1.Unmarshal(encoded, &extensions); err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("标识扩展编码错误")
		}
		fields = fields[1:]
	}
	if len(fields) != 0 {
		return nil, fmt.Errorf("标识存在多余字段")
	}
	return identity, nil
}

func sm9IdentifierTaggedValue(value asn1.RawValue, tag int) ([]byte, error) {
	if value.IsCompound {
		var inner asn1.RawValue
		rest, err := asn1.Unmarshal(value.Bytes, &inner)
		if err != nil || len(rest) != 0 || inner.Class != 0 || inner.Tag != tag || inner.IsCompound {
			return nil, fmt.Errorf("标识可选字段类型错误")
		}
		return inner.FullBytes, nil
	}
	return asn1.Marshal(asn1.RawValue{Tag: tag, Bytes: value.Bytes})
}

// A default Identifier carries the existing user's exact identity bytes.
// validStart describes this newly generated identifier, not certificate trust.
func defaultSM9Identifier2026(uid []byte, start time.Time) ([]byte, error) {
	if len(uid) == 0 {
		return nil, fmt.Errorf("SM9标识不能为空")
	}
	return asn1.Marshal(struct {
		Type  asn1.ObjectIdentifier
		Alias string `asn1:"utf8"`
		Data  []byte
		Start time.Time `asn1:"generalized"`
	}{asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 302}, "SM9", uid, start.UTC().Truncate(time.Second)})
}

func parseSM9Signed2026(der, detached []byte) ([]sm9SignerMaterial2026, error) {
	var outer auth2026Wrapper
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || !outer.Type.Equal(sm9SignedOID2026) || outer.Content.Class != 2 || outer.Content.Tag != 0 || !outer.Content.IsCompound {
		return nil, fmt.Errorf("不是SM9 SignedData ContentInfo")
	}
	// encoding/asn1 intentionally ignores unknown trailing SEQUENCE fields.
	// SignedData is an exact ContentInfo, so reject them before verification.
	outerDER, err := asn1.Marshal(outer)
	if err != nil || !bytes.Equal(outerDER, der) {
		return nil, fmt.Errorf("SM9 ContentInfo存在多余或非DER字段")
	}
	var body sm9SignedBody2026
	rest, err = asn1.Unmarshal(outer.Content.Bytes, &body)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("SM9 SignedData结构错误")
	}
	canonical, err := asn1.Marshal(body)
	if err != nil || !bytes.Equal(canonical, outer.Content.Bytes) {
		return nil, fmt.Errorf("SM9 SignedData存在多余或非DER字段")
	}
	if body.Version != 2 || len(body.Signers) == 0 || !body.Content.Type.Equal(sm9DataOID2026) {
		return nil, fmt.Errorf("SM9版本、签名者或内容类型错误")
	}
	if len(body.Digests) != 1 || !body.Digests[0].Algorithm.Equal(sm9DigestOID2026) {
		return nil, fmt.Errorf("SM9摘要集合不是SM3")
	}
	content := detached
	if len(body.Content.Content.FullBytes) > 0 {
		wrapper := body.Content.Content
		if wrapper.Class != 2 || wrapper.Tag != 0 || !wrapper.IsCompound {
			return nil, fmt.Errorf("SM9内嵌内容标签错误")
		}
		rest, err = asn1.Unmarshal(wrapper.Bytes, &content)
		if err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("SM9内嵌内容错误")
		}
	} else if detached == nil {
		return nil, fmt.Errorf("缺少分离原文")
	}
	digest := sm3.Sum(content)
	materials := make([]sm9SignerMaterial2026, 0, len(body.Signers))
	for _, signer := range body.Signers {
		if signer.Version != 2 || !signer.Digest.Algorithm.Equal(sm9DigestOID2026) || !signer.Algorithm.Algorithm.Equal(sm9SignatureOID2026) {
			return nil, fmt.Errorf("SM9签名者版本或算法错误")
		}
		identity, err := sm9IdentifierData2026(signer.Identifier)
		if err != nil {
			return nil, err
		}
		// Guard empty/malformed points before calling the third-party VerifyASN1.
		if len(signer.Signature.H) != 32 || signer.Signature.S.BitLength != 520 || len(signer.Signature.S.Bytes) != 65 || signer.Signature.S.Bytes[0] != 4 {
			return nil, fmt.Errorf("SM9签名分量长度或点格式错误")
		}
		signed := append([]byte{}, content...)
		if signer.Attributes != nil {
			count := 0
			for _, attribute := range signer.Attributes {
				if attribute.Type.Equal(sm9MessageDigestOID2026) {
					count++
					if len(attribute.Values) != 1 {
						return nil, fmt.Errorf("messageDigest值不唯一")
					}
					var value []byte
					rest, err := asn1.Unmarshal(attribute.Values[0].FullBytes, &value)
					if err != nil || len(rest) != 0 || !bytes.Equal(value, digest[:]) {
						return nil, fmt.Errorf("SM9原文摘要不一致")
					}
				}
			}
			if count != 1 {
				return nil, fmt.Errorf("messageDigest属性缺少或重复")
			}
			signed, err = asn1.MarshalWithParams(signer.Attributes, "set")
			if err != nil {
				return nil, err
			}
		}
		signature, err := asn1.Marshal(signer.Signature)
		if err != nil {
			return nil, err
		}
		materials = append(materials, sm9SignerMaterial2026{append([]byte{}, signer.Identifier.FullBytes...), identity, signed, signature})
	}
	return materials, nil
}
