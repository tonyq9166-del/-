package main

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/emmansun/gmsm/sm9"
)

// GB/T 41389-2022 specifies the uncompressed SM9 signing master public point
// as 04 || X1 || X2 || Y1 || Y2, each component 32 bytes, high then low.
// Raw coordinate tools omit only 04 and/or the ASN.1 BIT STRING envelope.
// Preserve that exact component order; never try coordinate permutations.
func unmarshalSM9SignMasterPublicCompatible(input []byte) (*sm9.SignMasterPublicKey, error) {
	var point []byte
	switch {
	case len(input) == 128:
		point = append([]byte{4}, input...)
	case len(input) == 129 && input[0] == 4:
		point = bytes.Clone(input)
	default:
		// The previous importer accepts BIT STRING and SEQUENCE { BIT STRING }.
		// Decode their complete framing before invoking gmsm: its public raw
		// decoder indexes point[0] and does not reject unconsumed trailing data.
		var outer asn1.RawValue
		rest, err := asn1.Unmarshal(input, &outer)
		if err != nil || len(rest) != 0 || outer.Class != 0 {
			return nil, errors.New("SM9签名主公钥格式无法识别：需要完整 DER、128 字节坐标或 129 字节点")
		}
		encodedPoint := input
		if outer.Tag == asn1.TagSequence && outer.IsCompound {
			encodedPoint = outer.Bytes
		}
		var bits asn1.BitString
		rest, err = asn1.Unmarshal(encodedPoint, &bits)
		if err != nil || len(rest) != 0 || bits.BitLength != len(bits.Bytes)*8 {
			return nil, errors.New("SM9签名主公钥 DER 必须包含一个完整的按字节对齐 BIT STRING")
		}
		point = bits.Bytes
	}
	validLength := len(point) == 129 && point[0] == 4 || len(point) == 65 && (point[0] == 2 || point[0] == 3)
	if !validLength {
		return nil, fmt.Errorf("SM9签名主公钥点长度或前缀错误：收到 %d 字节", len(point))
	}
	pub, err := sm9.UnmarshalSignMasterPublicKeyRaw(point)
	if err != nil {
		return nil, fmt.Errorf("SM9签名主公钥不是有效的 G2 曲线点：%w", err)
	}
	canonical := pub.Bytes()
	if len(canonical) != 129 || canonical[0] != 4 || bytes.Equal(canonical[1:], make([]byte, 128)) {
		return nil, errors.New("SM9签名主公钥不能是无穷远点")
	}
	if len(point) == 129 && !bytes.Equal(canonical, point) {
		return nil, errors.New("SM9签名主公钥坐标编码未能保持原值")
	}
	return pub, nil
}
