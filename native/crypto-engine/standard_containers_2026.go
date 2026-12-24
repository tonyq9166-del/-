package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs"
)

// These are containers from GB/T 35275-2026 / GB/T 47471-2026, not an
// application-specific envelope. Existing CMS and raw SM2/SM9 commands keep
// their former wire format. The standards take effect on 2026-11-01.
func handleStandardContainer2026(req request) (map[string]any, error) {
	if req.ParameterSet != "SM2" && req.ParameterSet != "SM9" {
		return nil, fmt.Errorf("容器体系请选择SM2或SM9")
	}
	switch req.Purpose {
	case "encrypted-create", "encrypted-open":
		return handleEncryptedData2026(req)
	case "agreement-create", "agreement-inspect":
		return handleAgreementInfo2026(req)
	case "signed-envelope-create", "signed-envelope-open":
		if req.ParameterSet == "SM2" {
			return handleSM2SignedEnvelope2026(req)
		}
		return handleSM9SignedEnvelope2026(req)
	default:
		return nil, fmt.Errorf("不支持的2026容器操作")
	}
}

func strictDER2026(der []byte, target any, label string) error {
	rest, err := asn1.Unmarshal(der, target)
	if err != nil || len(rest) != 0 {
		return fmt.Errorf("%s不是完整DER", label)
	}
	// encoding/asn1.Unmarshal needs a pointer, whereas Marshal accepts the
	// pointed-to value (Marshal(pointer) is not supported by encoding/asn1).
	value := reflect.ValueOf(target)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return fmt.Errorf("%s解析目标错误", label)
	}
	canonical, err := asn1.Marshal(value.Elem().Interface())
	if err != nil || !bytes.Equal(canonical, der) {
		return fmt.Errorf("%s存在多余或非DER字段", label)
	}
	return nil
}

func openContentInfo2026(der []byte, oid asn1.ObjectIdentifier) ([]byte, error) {
	var ci auth2026Wrapper
	if err := strictDER2026(der, &ci, "ContentInfo"); err != nil {
		return nil, err
	}
	if !ci.Type.Equal(oid) || ci.Content.Class != 2 || ci.Content.Tag != 0 || !ci.Content.IsCompound {
		return nil, fmt.Errorf("ContentInfo类型或显式[0]包装错误")
	}
	return ci.Content.Bytes, nil
}

func wrapContentInfo2026(oid asn1.ObjectIdentifier, body any) ([]byte, error) {
	inner, err := asn1.Marshal(body)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(auth2026Wrapper{Type: oid, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
}

func containerOID2026(family string, kind int) asn1.ObjectIdentifier {
	branch := 2
	if family == "SM9" {
		branch = 4
	}
	return asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, branch, kind}
}

func containerFormat2026(family, kind string) string {
	standard := "GB/T 35275-2026"
	if family == "SM9" {
		standard = "GB/T 47471-2026"
	}
	return standard + " " + kind
}

func containerInput2026(req request) ([]byte, error) {
	if !req.inputPresent && req.Input == "" {
		return nil, fmt.Errorf("请提供input字段；空原文请明确传入空字符串")
	}
	b, e := base64.StdEncoding.DecodeString(req.Input)
	if e != nil {
		return nil, fmt.Errorf("原文不是有效Base64")
	}
	return b, nil
}

// Reuse the production SM4-CBC/PKCS#7 and SM4-GCM/CCM implementations. AEAD
// ciphertext in EncryptedData includes its tag; AuthEnvelopedData's separate
// mac field is a different container and is never substituted here.
func encryptContent2026(plain, key []byte, mode string, nonce []byte) (pkix.AlgorithmIdentifier, []byte, error) {
	if len(key) != 16 {
		return pkix.AlgorithmIdentifier{}, nil, fmt.Errorf("SM4密钥必须为16字节")
	}
	mode = strings.ToUpper(mode)
	if mode == "" {
		mode = "CBC"
	}
	if mode == "CBC" {
		if nonce != nil && len(nonce) != 16 {
			return pkix.AlgorithmIdentifier{}, nil, fmt.Errorf("CBC IV必须为16字节")
		}
		var alg *pkix.AlgorithmIdentifier
		var ct []byte
		var err error
		if nonce == nil {
			alg, ct, err = pkcs.SM4CBC.Encrypt(rand.Reader, key, plain)
		} else {
			alg, ct, err = pkcs.SM4CBC.Encrypt(bytes.NewReader(nonce), key, plain)
		}
		if err != nil {
			return pkix.AlgorithmIdentifier{}, nil, err
		}
		return *alg, ct, nil
	}
	oid := sm4GCMOID2026
	if mode == "CCM" {
		oid = sm4CCMOID2026
	} else if mode != "GCM" {
		return pkix.AlgorithmIdentifier{}, nil, fmt.Errorf("内容加密模式请选择CBC、GCM或CCM")
	}
	if nonce == nil {
		nonce = make([]byte, 12)
		if _, e := rand.Read(nonce); e != nil {
			return pkix.AlgorithmIdentifier{}, nil, e
		}
	}
	p := auth2026Parameters{Nonce: nonce, TagLength: 16}
	aead, e := auth2026AEAD(key, oid, p)
	if e != nil {
		return pkix.AlgorithmIdentifier{}, nil, e
	}
	params, e := asn1.Marshal(p)
	if e != nil {
		return pkix.AlgorithmIdentifier{}, nil, e
	}
	return pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: params}}, aead.Seal(nil, nonce, plain, nil), nil
}

func decryptContent2026(content auth2026Content, key []byte) ([]byte, bool, error) {
	if len(key) != 16 {
		return nil, false, fmt.Errorf("SM4密钥必须为16字节")
	}
	if content.Algorithm.Algorithm.Equal(sm4CBCOID2026) {
		var iv []byte
		if e := strictDER2026(content.Algorithm.Parameters.FullBytes, &iv, "CBC IV"); e != nil {
			return nil, false, e
		}
		if len(iv) != 16 || len(content.Encrypted) == 0 || len(content.Encrypted)%16 != 0 {
			return nil, false, fmt.Errorf("CBC IV或密文长度错误")
		}
		plain, e := pkcs.SM4CBC.Decrypt(key, &content.Algorithm.Parameters, content.Encrypted)
		if e != nil {
			return nil, false, fmt.Errorf("CBC解密或PKCS#7填充检查失败；CBC不提供完整性鉴别")
		}
		return plain, false, nil
	}
	var p auth2026Parameters
	if e := strictDER2026(content.Algorithm.Parameters.FullBytes, &p, "AEAD参数"); e != nil {
		return nil, false, e
	}
	aead, e := auth2026AEAD(key, content.Algorithm.Algorithm, p)
	if e != nil {
		return nil, false, e
	}
	plain, e := aead.Open(nil, p.Nonce, content.Encrypted, nil)
	if e != nil {
		return nil, false, fmt.Errorf("内容鉴别失败，未输出原文")
	}
	return plain, true, nil
}

type encryptedDataSM2_2026 struct {
	Version     int
	Content     auth2026Content
	Unprotected []auth2026Attribute `asn1:"optional,tag:1,set"`
}
type encryptedDataSM9_2026 struct {
	Version     int
	Content     sm9EncryptedContent2026
	Unprotected []auth2026Attribute `asn1:"optional,tag:1,set"`
}

func handleEncryptedData2026(req request) (map[string]any, error) {
	key, e := decode(req.Key, "SM4内容密钥")
	if e != nil {
		return nil, e
	}
	defer clear(key)
	if len(key) != 16 {
		return nil, fmt.Errorf("SM4密钥必须为16字节")
	}
	oid := containerOID2026(req.ParameterSet, 5)
	format := containerFormat2026(req.ParameterSet, "EncryptedData")
	if req.Purpose == "encrypted-create" {
		plain, e := containerInput2026(req)
		if e != nil {
			return nil, e
		}
		var iv []byte
		if req.IV != "" {
			iv, e = decode(req.IV, "IV/Nonce")
			if e != nil {
				return nil, e
			}
		}
		alg, ct, e := encryptContent2026(plain, key, req.Context, iv)
		if e != nil {
			return nil, e
		}
		contentType := containerOID2026(req.ParameterSet, 1)
		var result []byte
		if req.ParameterSet == "SM2" {
			result, e = wrapContentInfo2026(oid, encryptedDataSM2_2026{Version: 2, Content: auth2026Content{Type: contentType, Algorithm: alg, Encrypted: ct}})
		} else {
			result, e = wrapContentInfo2026(oid, encryptedDataSM9_2026{Version: 2, Content: sm9EncryptedContent2026{Type: contentType, Algorithm: alg, Encrypted: ct}})
		}
		if e != nil {
			return nil, e
		}
		observer.Emit(req.observer, observer.Step{Title: "EncryptedData实际内容加密", Formula: "EncryptedData=SEQUENCE(version=2,EncryptedContentInfo); C=SM4-Enc(K,M)", Principle: "容器不含接收者或加密密钥。CBC仅保密；GCM/CCM通过真实AEAD同时产生鉴别标签。", Values: []observer.Value{observer.Bytes("实际内容密钥", key), observer.Bytes("实际密文及可能的AEAD标签", ct), observer.Text("算法OID", alg.Algorithm.String()), observer.Bytes("实际DER", result)}})
		return map[string]any{"ciphertext": encoded(result), "format": format, "contentType": contentType.String(), "authenticated": !alg.Algorithm.Equal(sm4CBCOID2026), "structureChecked": true}, nil
	}
	der, e := decode(req.Ciphertext, "EncryptedData")
	if e != nil {
		return nil, e
	}
	inner, e := openContentInfo2026(der, oid)
	if e != nil {
		return nil, e
	}
	var content auth2026Content
	if req.ParameterSet == "SM2" {
		var body encryptedDataSM2_2026
		if e = strictDER2026(inner, &body, "SM2 EncryptedData"); e != nil {
			return nil, e
		}
		if body.Version != 2 {
			return nil, fmt.Errorf("SM2 EncryptedData版本应为2")
		}
		content = body.Content
	} else {
		var body encryptedDataSM9_2026
		if e = strictDER2026(inner, &body, "SM9 EncryptedData"); e != nil {
			return nil, e
		}
		if body.Version != 2 {
			return nil, fmt.Errorf("SM9 EncryptedData版本应为2")
		}
		content = auth2026Content{Type: body.Content.Type, Algorithm: body.Content.Algorithm, Encrypted: body.Content.Encrypted, Shared1: body.Content.Shared1, Shared2: body.Content.Shared2}
	}
	plain, authenticated, e := decryptContent2026(content, key)
	if e != nil {
		return nil, e
	}
	return map[string]any{"plaintext": encoded(plain), "format": format, "contentType": content.Type.String(), "authenticated": authenticated, "structureChecked": true}, nil
}
