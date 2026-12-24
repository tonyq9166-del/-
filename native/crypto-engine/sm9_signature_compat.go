package main

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/emmansun/gmsm/sm9"
)

// SM9 raw signatures carry the same h and G1 point S as the existing ASN.1
// signature. This adapter changes only their envelope; it never hashes the
// message, changes the identity, or substitutes a different verification rule.
// The 96-byte h||x||y and 97-byte h||04||x||y layouts are also implemented by
// https://docs.rs/gm-sm9-rs/latest/src/gm_sm9_rs/sign.rs.html (from_bytes).
// The 65-byte h||02/03||x layout uses gmsm's G1 compressed-point decoder.
// The native verifier remains gmsm v0.43.0 VerifyASN1 throughout.
type sm9VerificationSignature struct {
	DER    []byte
	Format string
	Valid  bool
	Detail string
}

func sm9SignatureParts(der []byte) ([]byte, asn1.BitString, bool) {
	var sequence asn1.RawValue
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 || sequence.Class != 0 || sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
		return nil, asn1.BitString{}, false
	}
	var h []byte
	rest, err = asn1.Unmarshal(sequence.Bytes, &h)
	if err != nil {
		return nil, asn1.BitString{}, false
	}
	var point asn1.BitString
	rest, err = asn1.Unmarshal(rest, &point)
	return h, point, err == nil && len(rest) == 0
}

func sm9SignatureValueError(h []byte, point asn1.BitString) error {
	// This is the SM9 group order already used by gmsm's native verifier.
	order, _ := new(big.Int).SetString("b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25", 16)
	scalar := new(big.Int).SetBytes(h)
	if scalar.Sign() <= 0 || scalar.Cmp(order) >= 0 {
		return errors.New("SM9签名的 h 必须在 1 到 N-1 之间")
	}
	if point.BitLength != 520 || len(point.Bytes) != 65 || point.Bytes[0] != 4 {
		return errors.New("SM9签名的 S 必须为 65 字节非压缩点（04||x||y）")
	}
	if bytes.Equal(point.Bytes[1:], make([]byte, 64)) {
		return errors.New("SM9签名的 S 不能是无穷远点")
	}
	// The exported G1 importer performs the curve validation used by signature
	// verification. No encryption operation or key is produced or
	// used: the temporary wrapper is only a way to call gmsm's G1 decoder.
	decoded, err := sm9.UnmarshalEncryptMasterPublicKeyRaw(point.Bytes)
	if err != nil || !bytes.Equal(decoded.Bytes(), point.Bytes) {
		return errors.New("SM9签名的 S 不是有效的 SM9 G1 曲线点")
	}
	return nil
}

func decompressSM9SignaturePoint(input []byte) ([]byte, error) {
	if len(input) != 33 || (input[0] != 2 && input[0] != 3) {
		return nil, errors.New("SM9压缩签名的 S 必须为 33 字节压缩点（02/03||x）")
	}
	// Reuse gmsm's exported G1 decoder, without performing encryption or
	// introducing a separate curve implementation. Bytes returns 04||x||y.
	decoded, err := sm9.UnmarshalEncryptMasterPublicKeyRaw(input)
	if err != nil {
		return nil, errors.New("SM9签名的 S 不是有效的 SM9 G1 压缩曲线点")
	}
	point := decoded.Bytes()
	if len(point) != 65 || point[0] != 4 || bytes.Equal(point[1:], make([]byte, 64)) {
		return nil, errors.New("SM9签名的 S 不能是无穷远点")
	}
	// The upstream compressed decoder accepts a buffer with trailing bytes
	// and its field reader may reduce noncanonical values. Exact length above
	// and this round-trip check retain the original x and selected y parity.
	if !bytes.Equal(point[1:33], input[1:]) || point[64]&1 != input[0]&1 {
		return nil, errors.New("SM9签名的 S 压缩曲线点坐标无效")
	}
	return point, nil
}

func normalizeSM9VerificationSignature(input []byte) (sm9VerificationSignature, error) {
	// Recognize a complete ASN.1 envelope before considering fixed-size raw
	// layouts. Conversely, a raw h beginning with 0x30 is not assumed to be DER.
	if h, point, ok := sm9SignatureParts(input); ok {
		result := sm9VerificationSignature{DER: input, Format: "asn1-der", Valid: true}
		if err := sm9SignatureValueError(h, point); err != nil {
			// Keep the existing DER command's verified:false result for invalid
			// signature values. The guard also prevents the upstream parser from
			// indexing an empty BIT STRING before it can reject it.
			result.Valid, result.Detail = false, err.Error()
		}
		return result, nil
	}
	var point []byte
	format := ""
	switch len(input) {
	case 65:
		var err error
		point, err = decompressSM9SignaturePoint(input[32:])
		if err != nil {
			return sm9VerificationSignature{}, err
		}
		format = "h-compressed-point"
	case 96:
		point = append([]byte{4}, input[32:]...)
		format = "h-xy"
	case 97:
		point = input[32:]
		format = "h-point"
	default:
		var outer asn1.RawValue
		if rest, err := asn1.Unmarshal(input, &outer); err == nil && len(rest) == 0 && outer.Class == 0 && outer.Tag == asn1.TagSequence && outer.IsCompound {
			// Existing callers also pass structurally incomplete DER signatures
			// (for example 30 00) as negative controls and expect verified:false.
			return sm9VerificationSignature{DER: input, Format: "asn1-der", Detail: "SM9签名 DER 缺少有效的 h 和 S 分量"}, nil
		}
		return sm9VerificationSignature{}, fmt.Errorf("SM9签名格式无法识别：收到 %d 字节；支持 ASN.1 DER、65 字节 h||02/03||x、96 字节 h||x||y 或 97 字节 h||04||x||y", len(input))
	}
	parts := sm9Signature2026{H: input[:32], S: asn1.BitString{Bytes: point, BitLength: len(point) * 8}}
	if err := sm9SignatureValueError(parts.H, parts.S); err != nil {
		return sm9VerificationSignature{}, err
	}
	der, err := asn1.Marshal(parts)
	if err != nil {
		return sm9VerificationSignature{}, err
	}
	return sm9VerificationSignature{DER: der, Format: format, Valid: true}, nil
}
