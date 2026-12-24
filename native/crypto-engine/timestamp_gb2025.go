package main

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/asn1"
	"fmt"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm9"
)

var timestampContentOID2025 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
var timestampContentAttributeOID2025 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}

// This adapter verifies the real SignedData signature/content, not certificate
// trust, TSA authorization, revocation, trusted clocks or standard certification.
// JSON returns the exact native-verified TSTInfo for the independent UI checks.
func handleTimestamp2025(req request) (map[string]any, error) {
	if req.ParameterSet != "SM2" && req.ParameterSet != "SM9" {
		return nil, fmt.Errorf("国密时间戳体系请选择SM2或SM9")
	}
	der, e := decode(req.Signature, "TimeStampToken")
	if e != nil {
		return nil, e
	}
	if len(der) > 4*1024*1024 {
		return nil, fmt.Errorf("时间戳令牌超过4MiB")
	}
	inner, e := openContentInfo2026(der, containerOID2026(req.ParameterSet, 2))
	if e != nil {
		return nil, e
	}
	var content []byte
	var signers int
	if req.ParameterSet == "SM2" {
		var body sm2SignedBody2026
		if e = strictDER2026(inner, &body, "SM2时间戳SignedData"); e != nil {
			return nil, e
		}
		if body.Version != 1 || len(body.Signers) != 1 || len(body.Digests) != 1 || !timestampSM3OID2025(body.Digests[0].Algorithm) {
			return nil, fmt.Errorf("SM2时间戳版本、摘要或签名者数量错误")
		}
		s := body.Signers[0]
		if (s.Version != 1 && s.Version != 2) || !timestampSM3OID2025(s.Digest.Algorithm) || (!s.Algorithm.Algorithm.Equal(pkcs7.OIDDigestEncryptionAlgorithmSM2) && !s.Algorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSM2SM3)) {
			return nil, fmt.Errorf("SM2时间戳签名者版本或算法错误")
		}
		content, e = timestampContent2025(body.Content, "SM2")
		if e != nil {
			return nil, e
		}
		if e = timestampSignedAttributes2025(s.Attributes, body.Content.Type, content); e != nil {
			return nil, e
		}
		parsed, e := pkcs7.Parse(der)
		if e != nil {
			return nil, e
		}
		if s.Digest.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSM3) && s.Algorithm.Algorithm.Equal(pkcs7.OIDDigestEncryptionAlgorithmSM2) {
			if e = parsed.Verify(); e != nil {
				return map[string]any{"verified": false, "detail": "SM2时间戳签名验证失败: " + e.Error(), "trustChecked": false}, nil
			}
		} else {
			// GB/T33560-2026 explicitly assigns .401.1 to unkeyed SM3.
			// Upstream v0.43.0 does not know this OID. Verify the original
			// signedAttrs through its genuine SM2 primitive; never replace or
			// re-encode an algorithm identifier in received signature material.
			var selected *ecdsa.PublicKey
			for _, cert := range parsed.Certificates {
				if s.Identity.Serial != nil && cert.SerialNumber.Cmp(s.Identity.Serial) == 0 && pkcs7.IssuerNamesEqual(cert.RawIssuer, s.Identity.Issuer.FullBytes) {
					if selected != nil {
						return nil, fmt.Errorf("TSA签名证书标识重复")
					}
					if !sm2.IsSM2PublicKey(cert.PublicKey) {
						return nil, fmt.Errorf("TSA签名公钥不是SM2")
					}
					selected = cert.PublicKey.(*ecdsa.PublicKey)
				}
			}
			if selected == nil {
				return nil, fmt.Errorf("未找到TSA签名证书")
			}
			input, e := asn1.MarshalWithParams(s.Attributes, "set")
			if e != nil {
				return nil, e
			}
			if !sm2.VerifyASN1WithSM2(selected, []byte("1234567812345678"), input, s.Signature) {
				return map[string]any{"verified": false, "detail": "SM2时间戳签名验证失败", "trustChecked": false}, nil
			}
		}
		if !bytes.Equal(parsed.Content, content) || len(parsed.Signers) != 1 {
			return nil, fmt.Errorf("SM2原生验签内容与本次TSTInfo不一致")
		}
		signers = len(parsed.Signers)
	} else {
		var body sm9SignedBody2026
		if e = strictDER2026(inner, &body, "SM9时间戳SignedData"); e != nil {
			return nil, e
		}
		if body.Version != 2 || len(body.Signers) != 1 || len(body.Digests) != 1 || !timestampSM3OID2025(body.Digests[0].Algorithm) {
			return nil, fmt.Errorf("SM9时间戳版本、摘要或签名者数量错误")
		}
		content, e = timestampContent2025(body.Content, "SM9")
		if e != nil {
			return nil, e
		}
		s := body.Signers[0]
		if s.Version != 2 || !timestampSM3OID2025(s.Digest.Algorithm) || !s.Algorithm.Algorithm.Equal(sm9SignatureOID2026) {
			return nil, fmt.Errorf("SM9时间戳签名者版本或算法错误")
		}
		uid, e := sm9IdentifierData2026(s.Identifier)
		if e != nil {
			return nil, e
		}
		if e = timestampSignedAttributes2025(s.Attributes, body.Content.Type, content); e != nil {
			return nil, e
		}
		if len(s.Signature.H) != 32 || s.Signature.S.BitLength != 520 || len(s.Signature.S.Bytes) != 65 || s.Signature.S.Bytes[0] != 4 {
			return nil, fmt.Errorf("SM9时间戳签名分量错误")
		}
		masterDER, e := decode(req.MasterPublic, "SM9签名主公钥")
		if e != nil {
			return nil, e
		}
		master, e := observedUnmarshalSignMasterPublicKeyASN1(masterDER, req.observer)
		if e != nil {
			return nil, e
		}
		input, e := asn1.MarshalWithParams(s.Attributes, "set")
		if e != nil {
			return nil, e
		}
		sig, e := asn1.Marshal(s.Signature)
		if e != nil {
			return nil, e
		}
		if !sm9.VerifyASN1(master, uid, 1, input, sig) {
			return map[string]any{"verified": false, "detail": "SM9时间戳签名验证失败", "trustChecked": false}, nil
		}
		signers = 1
	}
	return map[string]any{"verified": true, "signers": signers, "content": encoded(content), "profile": "GB/T20520-2025-" + req.ParameterSet + "-v2", "trustChecked": false}, nil
}

func timestampSM3OID2025(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(sm9DigestOID2026) || oid.Equal(asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 401, 1})
}
func timestampContent2025(encap sm9Encap2026, family string) ([]byte, error) {
	if !encap.Type.Equal(timestampContentOID2025) && !encap.Type.Equal(containerOID2026(family, 1)) {
		return nil, fmt.Errorf("时间戳内嵌内容类型不支持或跨体系")
	}
	if encap.Content.Class != 2 || encap.Content.Tag != 0 || !encap.Content.IsCompound {
		return nil, fmt.Errorf("时间戳缺少内嵌TSTInfo")
	}
	var content []byte
	if e := strictDER2026(encap.Content.Bytes, &content, "TSTInfo OCTET STRING"); e != nil {
		return nil, e
	}
	var tst asn1.RawValue
	if e := strictDER2026(content, &tst, "TSTInfo"); e != nil {
		return nil, e
	}
	if tst.Class != 0 || tst.Tag != 16 || !tst.IsCompound {
		return nil, fmt.Errorf("TSTInfo不是SEQUENCE")
	}
	var version int
	if _, e := asn1.Unmarshal(tst.Bytes, &version); e != nil || version != 2 {
		return nil, fmt.Errorf("GB/T20520-2025 TSTInfo版本必须为2")
	}
	return content, nil
}

func timestampSignedAttributes2025(attributes []auth2026Attribute, contentType asn1.ObjectIdentifier, content []byte) error {
	if len(attributes) == 0 {
		return fmt.Errorf("时间戳签名缺少signedAttrs")
	}
	seen := make(map[string]bool)
	digest := sm3.Sum(content)
	hasType, hasDigest := false, false
	for _, a := range attributes {
		id := a.Type.String()
		if seen[id] {
			return fmt.Errorf("时间戳签名属性重复")
		}
		seen[id] = true
		if a.Type.Equal(timestampContentAttributeOID2025) {
			if len(a.Values) != 1 {
				return fmt.Errorf("时间戳content-type值不唯一")
			}
			var oid asn1.ObjectIdentifier
			if e := strictDER2026(a.Values[0].FullBytes, &oid, "content-type"); e != nil || !oid.Equal(contentType) {
				return fmt.Errorf("时间戳签名内容类型不一致")
			}
			hasType = true
		}
		if a.Type.Equal(sm9MessageDigestOID2026) {
			if len(a.Values) != 1 {
				return fmt.Errorf("时间戳messageDigest值不唯一")
			}
			var value []byte
			if e := strictDER2026(a.Values[0].FullBytes, &value, "messageDigest"); e != nil || !bytes.Equal(value, digest[:]) {
				return fmt.Errorf("时间戳TSTInfo实际摘要不一致")
			}
			hasDigest = true
		}
	}
	if !hasType || !hasDigest {
		return fmt.Errorf("时间戳缺少content-type或messageDigest签名属性")
	}
	return nil
}
