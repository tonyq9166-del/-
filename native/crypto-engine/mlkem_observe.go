package main

import (
	"fmt"
	"offline-crypto-tool/crypto-engine/internal/observedmlkem"
)

func handleMLKEMObserved(req request) (map[string]any, error) {
	publicSize, cipherSize, err := mlkemSizes(req.ParameterSet)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"parameterSet": req.ParameterSet}
	switch req.Command {
	case "mlkemGenerate", "mlkemDecapsulate":
		var seed []byte
		if req.Command == "mlkemDecapsulate" || req.Key != "" {
			seed, err = decodeMLKEM(req.Key, "ML-KEM 私钥种子 d || z", 64)
			if err != nil {
				return nil, err
			}
		}
		var ct []byte
		if req.Command == "mlkemDecapsulate" {
			ct, err = decodeMLKEM(req.Ciphertext, "ML-KEM 密文", cipherSize)
			if err != nil {
				return nil, err
			}
		}
		if req.ParameterSet == "ML-KEM-768" {
			key, e := observedmlkem.NewDecapsulationKey768WithObserver(seed, req.observer)
			if e != nil {
				return nil, e
			}
			if req.Command == "mlkemGenerate" {
				result["seed"] = encoded(key.Bytes())
				result["publicKey"] = encoded(key.EncapsulationKey().Bytes())
			} else {
				secret, e := key.Decapsulate(ct)
				if e != nil {
					return nil, e
				}
				result["sharedSecret"] = encoded(secret)
			}
		} else {
			key, e := observedmlkem.NewDecapsulationKey1024WithObserver(seed, req.observer)
			if e != nil {
				return nil, e
			}
			if req.Command == "mlkemGenerate" {
				result["seed"] = encoded(key.Bytes())
				result["publicKey"] = encoded(key.EncapsulationKey().Bytes())
			} else {
				secret, e := key.Decapsulate(ct)
				if e != nil {
					return nil, e
				}
				result["sharedSecret"] = encoded(secret)
			}
		}
	case "mlkemEncapsulate":
		pub, e := decodeMLKEM(req.PublicKey, "ML-KEM 公钥", publicSize)
		if e != nil {
			return nil, e
		}
		if req.ParameterSet == "ML-KEM-768" {
			key, e := observedmlkem.NewEncapsulationKey768WithObserver(pub, req.observer)
			if e != nil {
				return nil, e
			}
			secret, ct := key.Encapsulate()
			result["sharedSecret"] = encoded(secret)
			result["ciphertext"] = encoded(ct)
		} else {
			key, e := observedmlkem.NewEncapsulationKey1024WithObserver(pub, req.observer)
			if e != nil {
				return nil, e
			}
			secret, ct := key.Encapsulate()
			result["sharedSecret"] = encoded(secret)
			result["ciphertext"] = encoded(ct)
		}
	default:
		return nil, fmt.Errorf("不支持的ML-KEM观察操作")
	}
	return result, nil
}
