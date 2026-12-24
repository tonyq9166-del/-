package main

import (
	"crypto"
	"crypto/mlkem"
	"encoding/base64"
	"fmt"
)

// ML-KEM uses the final FIPS 203 (2024-08-13) algorithms implemented by Go's
// standard library. The private-key wire format here is only the 64-byte d || z
// seed, not a serialized expanded decapsulation key. Keep this seed secret.
// References: https://doi.org/10.6028/NIST.FIPS.203
//
//	https://doi.org/10.6028/NIST.SP.800-227 (2025-09-18)
type mlkemSeedKey interface {
	crypto.Decapsulator
	Bytes() []byte
}

func mlkemSizes(parameterSet string) (publicKeySize, ciphertextSize int, err error) {
	switch parameterSet {
	case "ML-KEM-768":
		return mlkem.EncapsulationKeySize768, mlkem.CiphertextSize768, nil
	case "ML-KEM-1024":
		return mlkem.EncapsulationKeySize1024, mlkem.CiphertextSize1024, nil
	default:
		return 0, 0, fmt.Errorf("ML-KEM 参数集必须为 ML-KEM-768 或 ML-KEM-1024")
	}
}

// Enforce the encoded bound before allocating. Canonical, padded standard
// Base64 avoids ambiguous encodings, whitespace, and unused non-zero pad bits.
func decodeMLKEM(value, label string, size int) ([]byte, error) {
	if len(value) != base64.StdEncoding.EncodedLen(size) {
		return nil, fmt.Errorf("%s必须为 %d 字节的标准带填充 Base64", label, size)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != size || encoded(decoded) != value {
		return nil, fmt.Errorf("%s必须为 %d 字节的标准带填充 Base64", label, size)
	}
	return decoded, nil
}

func mlkemPrivateKey(parameterSet string, seed []byte) (mlkemSeedKey, error) {
	switch parameterSet {
	case "ML-KEM-768":
		if seed == nil {
			return mlkem.GenerateKey768()
		}
		return mlkem.NewDecapsulationKey768(seed)
	case "ML-KEM-1024":
		if seed == nil {
			return mlkem.GenerateKey1024()
		}
		return mlkem.NewDecapsulationKey1024(seed)
	default:
		return nil, fmt.Errorf("不支持的 ML-KEM 参数集")
	}
}

func mlkemPublicKey(parameterSet string, publicKey []byte) (crypto.Encapsulator, error) {
	// NewEncapsulationKey checks both the FIPS 203 size and modulus checks. Do
	// not normalize coefficients: a non-canonical key must be rejected.
	switch parameterSet {
	case "ML-KEM-768":
		return mlkem.NewEncapsulationKey768(publicKey)
	case "ML-KEM-1024":
		return mlkem.NewEncapsulationKey1024(publicKey)
	default:
		return nil, fmt.Errorf("不支持的 ML-KEM 参数集")
	}
}

func handleMLKEM(req request) (map[string]any, error) {
	if req.observer != nil {
		return handleMLKEMObserved(req)
	}
	publicKeySize, ciphertextSize, err := mlkemSizes(req.ParameterSet)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"parameterSet": req.ParameterSet}
	switch req.Command {
	case "mlkemGenerate":
		var seed []byte
		if req.Key != "" {
			seed, err = decodeMLKEM(req.Key, "ML-KEM 私钥种子 d || z", mlkem.SeedSize)
			if err != nil {
				return nil, err
			}
		}
		key, err := mlkemPrivateKey(req.ParameterSet, seed)
		if err != nil {
			return nil, fmt.Errorf("ML-KEM 密钥生成失败：%w", err)
		}
		result["seed"] = encoded(key.Bytes())
		result["publicKey"] = encoded(key.Encapsulator().Bytes())
	case "mlkemEncapsulate":
		publicKey, err := decodeMLKEM(req.PublicKey, "ML-KEM 公钥", publicKeySize)
		if err != nil {
			return nil, err
		}
		key, err := mlkemPublicKey(req.ParameterSet, publicKey)
		if err != nil {
			return nil, fmt.Errorf("ML-KEM 公钥编码无效：%w", err)
		}
		// Production encapsulation always draws fresh randomness from Go's secure
		// random source. Deterministic mlkemtest APIs are test-only.
		sharedSecret, ciphertext := key.Encapsulate()
		result["ciphertext"] = encoded(ciphertext)
		result["sharedSecret"] = encoded(sharedSecret)
	case "mlkemDecapsulate":
		seed, err := decodeMLKEM(req.Key, "ML-KEM 私钥种子 d || z", mlkem.SeedSize)
		if err != nil {
			return nil, err
		}
		ciphertext, err := decodeMLKEM(req.Ciphertext, "ML-KEM 密文", ciphertextSize)
		if err != nil {
			return nil, err
		}
		key, err := mlkemPrivateKey(req.ParameterSet, seed)
		if err != nil {
			return nil, fmt.Errorf("ML-KEM 私钥恢复失败：%w", err)
		}
		sharedSecret, err := key.Decapsulate(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("ML-KEM 解封装失败：%w", err)
		}
		// FIPS 203 implicitly rejects an altered, correctly-sized ciphertext by
		// producing a replacement secret. Success is NOT ciphertext validity,
		// peer authentication, or key confirmation; no such flag is returned.
		result["sharedSecret"] = encoded(sharedSecret)
	default:
		return nil, fmt.Errorf("不支持的 ML-KEM 操作")
	}
	return result, nil
}
