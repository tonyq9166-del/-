package main

import (
	"encoding/asn1"
	"errors"
	"time"
)

// Validate the complete CertStatus CHOICE, including the contents of the
// IMPLICIT RevokedInfo. A RawValue survives an outer DER round-trip unchanged,
// so that round-trip alone cannot detect ignored members inside this field.
// RFC 6960 4.2.1/4.2.2.1; CRLReason is defined by RFC 5280 5.3.1.
// This function neither authenticates the responder nor establishes trust.
func ocspCertificateStatus(status asn1.RawValue, thisUpdate time.Time, skew time.Duration) (string, error) {
	if status.Class != asn1.ClassContextSpecific {
		return "", errors.New("OCSP证书状态标签错误")
	}
	switch status.Tag {
	case 0, 2:
		if status.IsCompound || len(status.Bytes) != 0 {
			return "", errors.New("OCSP good/unknown状态结构错误")
		}
		if status.Tag == 0 {
			return "good", nil
		}
		return "unknown", nil
	case 1:
		if !status.IsCompound {
			return "", errors.New("OCSP revoked状态结构错误")
		}
	default:
		return "", errors.New("OCSP未知证书状态标签")
	}

	var when asn1.RawValue
	rest, err := asn1.Unmarshal(status.Bytes, &when)
	if err != nil || when.Class != asn1.ClassUniversal || when.Tag != asn1.TagGeneralizedTime || when.IsCompound {
		return "", errors.New("OCSP吊销时间必须为GeneralizedTime")
	}
	// The OCSP time profile refers to RFC 5280: seconds and Z are mandatory;
	// fractions and offsets are not allowed. Do not normalize signed bytes.
	if len(when.Bytes) != 15 || when.Bytes[14] != 'Z' {
		return "", errors.New("OCSP吊销时间须包含秒和Z时区，不接受小数秒或偏移")
	}
	for _, b := range when.Bytes[:14] {
		if b < '0' || b > '9' {
			return "", errors.New("OCSP吊销时间含非法字符")
		}
	}
	var revokedAt time.Time
	if trailing, e := asn1.UnmarshalWithParams(when.FullBytes, &revokedAt, "generalized"); e != nil || len(trailing) != 0 || revokedAt.IsZero() || revokedAt.After(thisUpdate.Add(skew)) {
		return "", errors.New("OCSP吊销时间无效或晚于thisUpdate允许范围")
	}
	if len(rest) == 0 {
		return "revoked", nil
	}
	var reason asn1.RawValue
	tail, err := asn1.Unmarshal(rest, &reason)
	if err != nil || len(tail) != 0 || reason.Class != asn1.ClassContextSpecific || reason.Tag != 0 || !reason.IsCompound {
		return "", errors.New("OCSP RevokedInfo含多余字段或吊销原因不是[0] EXPLICIT")
	}
	var value asn1.Enumerated
	tail, err = asn1.Unmarshal(reason.Bytes, &value)
	if err != nil || len(tail) != 0 || value < 0 || value > 10 || value == 7 {
		return "", errors.New("OCSP吊销原因编码或CRLReason枚举值无效")
	}
	// Explicit reason 0 is valid and is distinct from an absent reason field;
	// do not round-trip an optional Go int (which would omit that value).
	return "revoked", nil
}
