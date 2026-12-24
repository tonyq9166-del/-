package main

// Pure-message signatures use the same pinned native ML-DSA/SLH-DSA library
// as certificate/CMS verification. No prehashing or classical substitution.
import (
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/emmansun/gmsm/mldsa"
	"github.com/emmansun/gmsm/slhdsa"
	"github.com/emmansun/gmsm/smx509"
)

func newPQCSigner(parameterSet string) (crypto.Signer, error) {
	switch parameterSet {
	case "ML-DSA-44":
		return mldsa.GenerateKey44(rand.Reader)
	case "ML-DSA-65":
		return mldsa.GenerateKey65(rand.Reader)
	case "ML-DSA-87":
		return mldsa.GenerateKey87(rand.Reader)
	default:
		if !strings.HasPrefix(parameterSet, "SLH-DSA-SHA2-") && !strings.HasPrefix(parameterSet, "SLH-DSA-SHAKE-") {
			return nil, fmt.Errorf("不支持的纯消息后量子签名参数集：%s", parameterSet)
		}
		parameters, ok := slhdsa.GetParameterSet(parameterSet)
		if !ok {
			return nil, fmt.Errorf("不支持的SLH-DSA参数集：%s", parameterSet)
		}
		return parameters.GenerateKey(rand.Reader)
	}
}

func pqcSignatureProfile(publicDER []byte, selected string) (pqcProfile, error) {
	ai, _, err := pqcSPKI(publicDER)
	if err != nil {
		return pqcProfile{}, err
	}
	profile := pqcAlgorithm(ai.Algorithm)
	if !profile.SignatureSupported || (profile.Family != "ML-DSA" && profile.Family != "SLH-DSA") {
		return profile, fmt.Errorf("公钥不是已支持的纯消息ML-DSA/SLH-DSA签名公钥")
	}
	if profile.Name != selected {
		return profile, fmt.Errorf("所选参数集%s与公钥实际%s不一致", selected, profile.Name)
	}
	return profile, nil
}

func pqcContext(value string) ([]byte, error) {
	if value == "" {
		return []byte{}, nil
	}
	if len(value) > base64.StdEncoding.EncodedLen(255) {
		return nil, fmt.Errorf("签名上下文最多255字节")
	}
	context, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(context) > 255 || encoded(context) != value {
		return nil, fmt.Errorf("签名上下文须为不超过255字节的标准Base64")
	}
	return context, nil
}

func verifyPQCMessage(public crypto.PublicKey, message, signature, context []byte) bool {
	switch key := public.(type) {
	case *mldsa.PublicKey44:
		return key.VerifyWithOptions(signature, message, &mldsa.Options{Context: context})
	case *mldsa.PublicKey65:
		return key.VerifyWithOptions(signature, message, &mldsa.Options{Context: context})
	case *mldsa.PublicKey87:
		return key.VerifyWithOptions(signature, message, &mldsa.Options{Context: context})
	case *slhdsa.PublicKey:
		return key.VerifyWithOptions(signature, message, &slhdsa.Options{Context: context})
	default:
		return false
	}
}

func handlePQCSignature(req request) (map[string]any, error) {
	context, err := pqcContext(req.Context)
	if err != nil {
		return nil, err
	}
	if req.Command == "pqcGenerate" {
		key, err := generatePQCSigner(req)
		if err != nil {
			return nil, err
		}
		privateDER, err := smx509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("PKCS#8私钥编码失败：%w", err)
		}
		publicDER, err := smx509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			return nil, err
		}
		profile, err := pqcSignatureProfile(publicDER, req.ParameterSet)
		if err != nil {
			return nil, err
		}
		return map[string]any{"parameterSet": profile.Name, "oid": profile.OID, "privateKey": encoded(privateDER), "privateKeyFormat": "PKCS#8 DER", "publicKey": encoded(publicDER), "publicKeyFormat": "SubjectPublicKeyInfo DER", "expectedSignatureBytes": profile.SignatureBytes, "trust": "not-evaluated"}, nil
	}
	message, err := messageBytes(req, "后量子签名完整原文")
	if err != nil {
		return nil, err
	}
	if len(message) > 8*1024*1024 {
		return nil, fmt.Errorf("独立后量子签名原文最多8 MiB，未截断或预先摘要")
	}
	var publicDER []byte
	var public crypto.PublicKey
	if req.Command == "pqcSign" {
		privateDER, err := decode(req.PrivateKey, "PKCS#8后量子签名私钥")
		if err != nil || len(privateDER) > 65536 {
			return nil, fmt.Errorf("请提供不超过64 KiB的有效PKCS#8私钥")
		}
		private, err := parsePQCKeyObserved(req, privateDER)
		if err != nil {
			return nil, fmt.Errorf("PKCS#8后量子私钥解析失败：%w", err)
		}
		signer, ok := private.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("所给私钥不支持签名")
		}
		public = signer.Public()
		publicDER, err = smx509.MarshalPKIXPublicKey(public)
		if err != nil {
			return nil, err
		}
		profile, err := pqcSignatureProfile(publicDER, req.ParameterSet)
		if err != nil {
			return nil, err
		}
		var options crypto.SignerOpts = &mldsa.Options{Context: context}
		if profile.Family == "SLH-DSA" {
			additional := make([]byte, profile.PublicKeyBytes/2)
			if _, err = io.ReadFull(rand.Reader, additional); err != nil {
				return nil, err
			}
			options = &slhdsa.Options{Context: context, AddRand: additional}
		}
		signature, err := signer.Sign(rand.Reader, message, options)
		if err != nil {
			return nil, err
		}
		if len(signature) != profile.SignatureBytes || !verifyPQCMessage(public, message, signature, context) {
			return nil, fmt.Errorf("本次签名未通过对应公钥的数学复核，未返回签名")
		}
		return map[string]any{"parameterSet": profile.Name, "oid": profile.OID, "signature": encoded(signature), "signatureBytes": len(signature), "publicKey": encoded(publicDER), "messageBytes": len(message), "context": encoded(context), "mode": "pure", "prehashed": false, "trust": "not-evaluated"}, nil
	}
	if req.Command != "pqcVerify" {
		return nil, fmt.Errorf("未知后量子签名操作")
	}
	publicDER, err = decode(req.PublicKey, "SPKI后量子签名公钥")
	if err != nil || len(publicDER) > 65536 {
		return nil, fmt.Errorf("请提供不超过64 KiB的有效SPKI公钥")
	}
	profile, err := pqcSignatureProfile(publicDER, req.ParameterSet)
	if err != nil {
		return nil, err
	}
	public, err = parsePQCPublicObserved(req, publicDER)
	if err != nil {
		return nil, err
	}
	signature, err := decode(req.Signature, "后量子签名值")
	if err != nil {
		return nil, err
	}
	verified := len(signature) == profile.SignatureBytes && verifyPQCMessage(public, message, signature, context)
	return map[string]any{"parameterSet": profile.Name, "oid": profile.OID, "verified": verified, "signatureBytes": len(signature), "messageBytes": len(message), "context": encoded(context), "mode": "pure", "prehashed": false, "trust": "not-evaluated"}, nil
}
