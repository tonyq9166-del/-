package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"

	"github.com/emmansun/gmsm/pkcs7"
)

const cmsPDFMaterialLimit = 128 * 1024

type cmsPDFContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue
}
type cmsPDFEnvelope struct {
	Version          int
	Recipients       []cmsPDFRecipient `asn1:"set"`
	EncryptedContent cmsPDFEncryptedContent
}
type cmsPDFRecipient struct {
	Version                int
	Identifier             cmsPDFIssuerSerial
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}

// Keep the CHOICE identifier as its exact DER. Replacing an SKI with a
// synthetic issuer/serial would change both recipient selection and CMS bytes.
type cmsPDFRecipientRaw struct {
	Version                int
	Identifier             asn1.RawValue
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}
type cmsPDFEnvelopeRaw struct {
	Version          int
	Recipients       []cmsPDFRecipientRaw `asn1:"set"`
	EncryptedContent cmsPDFEncryptedContent
}
type cmsPDFIssuerSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}
type cmsPDFEncryptedContent struct {
	Type      asn1.ObjectIdentifier
	Algorithm pkix.AlgorithmIdentifier
	Content   asn1.RawValue
}
type cmsPDFAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}
type cmsPDFRDNSET []cmsPDFAttribute
type cmsPDFOtherPrime struct{ Prime, Exponent, Coefficient *big.Int }
type cmsPDFPKCS1 struct {
	Version               int
	N                     *big.Int
	E                     int
	D, P, Q, DP, DQ, QInv *big.Int
	OtherPrimes           []cmsPDFOtherPrime `asn1:"optional"`
}
type cmsPDFPKCS8 struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// RawValue preserves its original bytes when marshalled. Check its DER headers
// and nested universal primitives separately before typed roundtrips, so an
// opaque Name or explicit wrapper cannot hide BER or a nonminimal INTEGER.
func cmsPDFCheckDER(data []byte, depth int) error {
	if depth > 32 {
		return fmt.Errorf("DER嵌套过深")
	}
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(data, &v)
	if err != nil || len(rest) != 0 {
		return fmt.Errorf("不是完整DER")
	}
	canonical, err := asn1.Marshal(asn1.RawValue{Class: v.Class, Tag: v.Tag, IsCompound: v.IsCompound, Bytes: v.Bytes})
	if err != nil || !bytes.Equal(canonical, data) {
		return fmt.Errorf("不是最短DER编码")
	}
	if v.Class == asn1.ClassUniversal {
		if v.Tag == 0 {
			return fmt.Errorf("DER不能包含EOC结束标记")
		}
		if v.IsCompound && v.Tag != asn1.TagSequence && v.Tag != asn1.TagSet {
			return fmt.Errorf("不支持构造型DER基础类型")
		}
		if !v.IsCompound && (v.Tag == asn1.TagSequence || v.Tag == asn1.TagSet) {
			return fmt.Errorf("DER序列或集合必须是构造型")
		}
		var value any
		switch v.Tag {
		case asn1.TagInteger:
			value = new(*big.Int)
		case asn1.TagOID:
			value = new(asn1.ObjectIdentifier)
		case asn1.TagBoolean:
			value = new(bool)
		case asn1.TagBitString:
			value = new(asn1.BitString)
		case asn1.TagNull:
			if v.IsCompound || len(v.Bytes) != 0 {
				return fmt.Errorf("NULL参数编码错误")
			}
		}
		if value != nil {
			if _, err = asn1.Unmarshal(data, value); err != nil {
				return fmt.Errorf("DER基础值错误")
			}
			var encodedValue []byte
			switch p := value.(type) {
			case **big.Int:
				encodedValue, err = asn1.Marshal(*p)
			case *asn1.ObjectIdentifier:
				encodedValue, err = asn1.Marshal(*p)
			case *bool:
				encodedValue, err = asn1.Marshal(*p)
			case *asn1.BitString:
				encodedValue, err = asn1.Marshal(*p)
			}
			if err != nil || !bytes.Equal(encodedValue, data) {
				return fmt.Errorf("DER基础值不是规范编码")
			}
		}
	}
	if v.IsCompound {
		remaining := v.Bytes
		var previous []byte
		for len(remaining) > 0 {
			var child asn1.RawValue
			remaining, err = asn1.Unmarshal(remaining, &child)
			if err != nil {
				return fmt.Errorf("DER子字段错误")
			}
			if v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSet && previous != nil && bytes.Compare(previous, child.FullBytes) > 0 {
				return fmt.Errorf("DER SET未排序")
			}
			if err = cmsPDFCheckDER(child.FullBytes, depth+1); err != nil {
				return err
			}
			previous = child.FullBytes
		}
	}
	return nil
}

func cmsPDFDecode(value, label string) ([]byte, error) {
	if len(value) == 0 || len(value) > base64.StdEncoding.EncodedLen(cmsPDFMaterialLimit) {
		return nil, fmt.Errorf("%s不能为空且不得超过128KiB", label)
	}
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(b) == 0 || len(b) > cmsPDFMaterialLimit {
		return nil, fmt.Errorf("%s须为128KiB以内的有效Base64材料", label)
	}
	return b, nil
}

func cmsPDFMaterial(value, label string, allowedPEM ...string) ([]byte, error) {
	b, err := cmsPDFDecode(value, label)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(b)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(trimmed)
		if block == nil || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
			return nil, fmt.Errorf("%s只支持一个无加密PEM块", label)
		}
		allowed := false
		for _, kind := range allowedPEM {
			if block.Type == kind {
				allowed = true
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%s的PEM类型不受支持", label)
		}
		b = block.Bytes
	}
	if err = cmsPDFCheckDER(b, 0); err != nil {
		return nil, fmt.Errorf("%s DER错误：%w", label, err)
	}
	return b, nil
}

func cmsPDFNullParameters(alg pkix.AlgorithmIdentifier) bool {
	// RFC 3370 section 4.2.1 requires an explicit NULL for rsaEncryption.
	return bytes.Equal(alg.Parameters.FullBytes, []byte{5, 0})
}

func cmsPDFOAEPHash(alg pkix.AlgorithmIdentifier) (crypto.Hash, error) {
	if len(alg.Parameters.FullBytes) != 0 && !bytes.Equal(alg.Parameters.FullBytes, []byte{5, 0}) {
		return 0, fmt.Errorf("OAEP摘要参数只能省略或为NULL")
	}
	var h crypto.Hash
	switch alg.Algorithm.String() {
	case "1.3.14.3.2.26":
		h = crypto.SHA1
	case "2.16.840.1.101.3.4.2.4":
		h = crypto.SHA224
	case "2.16.840.1.101.3.4.2.1":
		h = crypto.SHA256
	case "2.16.840.1.101.3.4.2.2":
		h = crypto.SHA384
	case "2.16.840.1.101.3.4.2.3":
		h = crypto.SHA512
	default:
		return 0, fmt.Errorf("OAEP仅支持SHA-1/224/256/384/512")
	}
	return h, nil
}

func cmsPDFKeyOptions(alg pkix.AlgorithmIdentifier) (crypto.DecrypterOpts, string, error) {
	if alg.Algorithm.Equal(pkcs7.OIDEncryptionAlgorithmRSA) {
		if !cmsPDFNullParameters(alg) {
			return nil, "", fmt.Errorf("rsaEncryption必须带NULL参数")
		}
		return nil, "RSAES-PKCS1-v1_5", nil
	}
	if alg.Algorithm.String() != "1.2.840.113549.1.1.7" {
		return nil, "", fmt.Errorf("仅支持RSAES-PKCS1-v1_5或RSAES-OAEP密钥传输")
	}
	var params []asn1.RawValue
	if err := strictDER2026(alg.Parameters.FullBytes, &params, "RSAES-OAEP参数"); err != nil {
		return nil, "", err
	}
	opts := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	previous := -1
	for _, field := range params {
		if field.Class != asn1.ClassContextSpecific || !field.IsCompound || field.Tag < 0 || field.Tag > 2 || field.Tag <= previous {
			return nil, "", fmt.Errorf("OAEP参数标签重复、乱序或不受支持")
		}
		previous = field.Tag
		var a pkix.AlgorithmIdentifier
		if err := strictDER2026(field.Bytes, &a, "OAEP显式算法参数"); err != nil {
			return nil, "", err
		}
		var err error
		switch field.Tag {
		case 0:
			opts.Hash, err = cmsPDFOAEPHash(a)
		case 1:
			if a.Algorithm.String() != "1.2.840.113549.1.1.8" {
				return nil, "", fmt.Errorf("OAEP掩码仅支持MGF1")
			}
			var h pkix.AlgorithmIdentifier
			if err = strictDER2026(a.Parameters.FullBytes, &h, "MGF1摘要参数"); err == nil {
				opts.MGFHash, err = cmsPDFOAEPHash(h)
			}
		case 2:
			if a.Algorithm.String() != "1.2.840.113549.1.1.9" {
				return nil, "", fmt.Errorf("OAEP标签仅支持pSpecified")
			}
			err = strictDER2026(a.Parameters.FullBytes, &opts.Label, "OAEP标签")
			if len(opts.Label) > 1024 {
				return nil, "", fmt.Errorf("OAEP标签最多1024字节")
			}
		}
		if err != nil {
			return nil, "", err
		}
	}
	return opts, fmt.Sprintf("RSAES-OAEP(hash=%s, MGF1=%s, labelBytes=%d)", opts.Hash, opts.MGFHash, len(opts.Label)), nil
}

func cmsPDFPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	inner := der
	var p8 cmsPDFPKCS8
	if err := strictDER2026(der, &p8, "PKCS#8私钥"); err == nil {
		if p8.Version != 0 || !p8.Algorithm.Algorithm.Equal(pkcs7.OIDEncryptionAlgorithmRSA) || !cmsPDFNullParameters(p8.Algorithm) {
			return nil, fmt.Errorf("只支持标准RSA PKCS#8私钥")
		}
		inner = p8.PrivateKey
		if err := cmsPDFCheckDER(inner, 0); err != nil {
			return nil, fmt.Errorf("PKCS#8内层RSA DER错误：%w", err)
		}
	}
	var p1 cmsPDFPKCS1
	if err := strictDER2026(inner, &p1, "PKCS#1私钥"); err != nil {
		return nil, err
	}
	if p1.N == nil || p1.N.BitLen() < 1024 || p1.N.BitLen() > 8192 || p1.E < 3 || p1.E > 2147483647 || p1.E%2 != 1 || len(p1.OtherPrimes) > 6 {
		return nil, fmt.Errorf("RSA实现范围为1024..8192位、合法奇数公钥指数及最多8个素因子")
	}
	if (p1.Version != 0 || len(p1.OtherPrimes) != 0) && (p1.Version != 1 || len(p1.OtherPrimes) == 0) {
		return nil, fmt.Errorf("RSA私钥版本与素因子字段不一致")
	}
	numbers := []*big.Int{p1.N, p1.D, p1.P, p1.Q, p1.DP, p1.DQ, p1.QInv}
	for _, prime := range p1.OtherPrimes {
		numbers = append(numbers, prime.Prime, prime.Exponent, prime.Coefficient)
	}
	for _, n := range numbers {
		if n == nil || n.Sign() <= 0 || n.BitLen() > p1.N.BitLen() {
			return nil, fmt.Errorf("RSA私钥参数无效或超过模数位数")
		}
	}
	key, err := x509.ParsePKCS1PrivateKey(inner)
	if err != nil {
		return nil, fmt.Errorf("RSA私钥解析失败：%w", err)
	}
	if err = key.Validate(); err != nil {
		return nil, fmt.Errorf("RSA私钥校验失败：%w", err)
	}
	return key, nil
}
