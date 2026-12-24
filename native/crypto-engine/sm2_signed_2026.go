package main

import (
	"crypto"
	"encoding/asn1"
	"fmt"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// This adapter is only for newly generated GB/T 35275-2026 containers.
// It never rewrites received signatures or the generic CMS default.
func sm2Signed2026(content []byte, cert *smx509.Certificate, key crypto.PrivateKey, detached bool) ([]byte, error) {
	return sm2Signed2026Observed(content, cert, key, detached, nil)
}
func sm2Signed2026Observed(content []byte, cert *smx509.Certificate, key crypto.PrivateKey, detached bool, observe observer.Observer) ([]byte, error) {
	if cert == nil {
		return nil, fmt.Errorf("缺少签名证书")
	}
	if !sm2.IsSM2PublicKey(cert.PublicKey) {
		return nil, fmt.Errorf("国密2026签名要求SM2证书")
	}
	if _, err := cmsSigningDigest(cert, key); err != nil {
		return nil, err
	}
	sd, err := pkcs7.NewSMSignedData(content)
	if err != nil {
		return nil, err
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSM3)
	sd.WithObserver(observe)
	if err = sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	if detached {
		sd.Detach()
	}
	original, err := sd.Finish()
	if err != nil {
		return nil, err
	}
	// Version is outside signedAttrs; preserve every attribute/signature byte.
	result, err := sm2GeneratedSignerVersion(original)
	if err != nil {
		return nil, err
	}
	check, err := pkcs7.Parse(result)
	if err != nil {
		return nil, err
	}
	if detached {
		check.Content = content
	}
	check.WithObserver(observe)
	if err = check.Verify(); err != nil {
		return nil, fmt.Errorf("新版SM2生成后验签失败: %w", err)
	}
	return result, nil
}

func sm2GeneratedSignerVersion(der []byte) ([]byte, error) {
	children := func(data []byte) ([]asn1.RawValue, error) {
		var out []asn1.RawValue
		for len(data) > 0 {
			var v asn1.RawValue
			rest, err := asn1.Unmarshal(data, &v)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			data = rest
		}
		return out, nil
	}
	wrap := func(v asn1.RawValue, fields []asn1.RawValue) ([]byte, error) {
		v.FullBytes = nil
		v.Bytes = nil
		for _, f := range fields {
			v.Bytes = append(v.Bytes, f.FullBytes...)
		}
		return asn1.Marshal(v)
	}
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || outer.Tag != 16 || outer.Class != 0 {
		return nil, fmt.Errorf("生成的ContentInfo结构错误")
	}
	ci, err := children(outer.Bytes)
	if err != nil || len(ci) != 2 {
		return nil, fmt.Errorf("生成的ContentInfo字段错误")
	}
	var oid asn1.ObjectIdentifier
	if _, err = asn1.Unmarshal(ci[0].FullBytes, &oid); err != nil || !oid.Equal(pkcs7.SM2OIDSignedData) {
		return nil, fmt.Errorf("不是国密SignedData")
	}
	if ci[1].Class != 2 || ci[1].Tag != 0 {
		return nil, fmt.Errorf("缺少国密显式包装")
	}
	var data asn1.RawValue
	rest, err = asn1.Unmarshal(ci[1].Bytes, &data)
	if err != nil || len(rest) != 0 || data.Tag != 16 {
		return nil, fmt.Errorf("生成的SignedData结构错误")
	}
	fields, err := children(data.Bytes)
	if err != nil || len(fields) < 4 {
		return nil, fmt.Errorf("生成的SignedData字段错误")
	}
	index := len(fields) - 1
	set := fields[index]
	signers, err := children(set.Bytes)
	if err != nil || set.Tag != 17 || set.Class != 0 || len(signers) != 1 {
		return nil, fmt.Errorf("生成的签名者集合错误")
	}
	parts, err := children(signers[0].Bytes)
	if err != nil || len(parts) < 6 {
		return nil, fmt.Errorf("生成的SignerInfo结构错误")
	}
	var version int
	if _, err = asn1.Unmarshal(parts[0].FullBytes, &version); err != nil || version != 1 {
		return nil, fmt.Errorf("生成器SignerInfo版本发生变化")
	}
	versionDER, err := asn1.Marshal(2)
	if err != nil {
		return nil, err
	}
	parts[0].FullBytes = versionDER
	signers[0].FullBytes, err = wrap(signers[0], parts)
	if err != nil {
		return nil, err
	}
	fields[index].FullBytes, err = wrap(set, signers)
	if err != nil {
		return nil, err
	}
	encoded, err := wrap(data, fields)
	if err != nil {
		return nil, err
	}
	ci[1].FullBytes = nil
	ci[1].Bytes = encoded
	ci[1].FullBytes, err = asn1.Marshal(ci[1])
	if err != nil {
		return nil, err
	}
	return wrap(outer, ci)
}
