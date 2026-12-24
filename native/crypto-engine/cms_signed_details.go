package main

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"strings"
	"time"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/smx509"
)

func cmsDigestName(oid asn1.ObjectIdentifier) string {
	names := map[string]string{"1.2.840.113549.2.5": "MD5", "1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.4": "SHA-224", "2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512", "1.2.156.10197.1.401": "SM3"}
	if name := names[oid.String()]; name != "" {
		return name
	}
	return oid.String()
}

func cmsSignatureName(oid asn1.ObjectIdentifier, actual string) string {
	names := map[string]string{"1.2.156.10197.1.301.1": "SM2-with-SM3", "1.2.156.10197.1.501": "SM2-with-SM3", "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.11": "SHA256-RSA", "1.2.840.113549.1.1.12": "SHA384-RSA", "1.2.840.113549.1.1.13": "SHA512-RSA", "1.2.840.10045.4.3.2": "ECDSA-SHA256", "1.2.840.10045.4.3.3": "ECDSA-SHA384", "1.2.840.10045.4.3.4": "ECDSA-SHA512"}
	if value := names[oid.String()]; value != "" {
		return value
	}
	if actual != "" {
		return actual
	}
	return oid.String()
}

func cmsCertificateDetails(cert *smx509.Certificate, index int) map[string]any {
	return map[string]any{"index": index, "subject": cert.Subject.String(), "issuer": cert.Issuer.String(), "serialNumber": cert.SerialNumber.Text(16), "notBefore": cert.NotBefore.UTC().Format(time.RFC3339), "notAfter": cert.NotAfter.UTC().Format(time.RFC3339), "der": encoded(cert.Raw), "signatureAlgorithm": cert.SignatureAlgorithm.String()}
}

// A successful response means a parseable report, not successful verification.
// Original content is returned once. Each signer refers to that shared content
// and the certificate array; the original signed attributes stay intact.
func verifyPKCS7Detailed(req request, signature []byte) (map[string]any, error) {
	encoding, err := pkcs7.InspectSignedDataEncoding(signature)
	if err != nil {
		return nil, fmt.Errorf("PKCS#7/CMS结构解析失败：%w", err)
	}
	container, err := pkcs7.Parse(signature)
	if err != nil {
		return nil, fmt.Errorf("PKCS#7/CMS结构解析失败：%w", err)
	}
	if len(encoding.SignerAttributes) != len(container.Signers) {
		return nil, fmt.Errorf("原始SignerInfo数量与解析结果不一致")
	}
	contentSource := "missing"
	contentAvailable := encoding.ContentPresent
	selectionStatus, selectionDetail := "valid", ""
	if contentAvailable {
		contentSource = "embedded"
	}
	// Embedded content is authoritative. A detached-mode toggle cannot replace
	// attached bytes and turn a tampered container into a different valid one.
	if !contentAvailable && (req.Detached || req.inputPresent) {
		content, e := messageBytes(req, "分离签名原文")
		if e != nil {
			if req.ParameterSet != "inspect" {
				return nil, e
			}
			selectionStatus, selectionDetail = "missing-material", e.Error()
		} else {
			container.Content, contentAvailable, contentSource = content, true, "external"
		}
	} else if contentAvailable && req.Detached {
		content, e := messageBytes(req, "分离签名原文")
		if e != nil {
			selectionStatus, selectionDetail = "missing-material", e.Error()
		} else if !bytes.Equal(content, container.Content) {
			selectionStatus, selectionDetail = "invalid", "提供的外部原文与容器内嵌内容不一致，未覆盖容器原文"
		}
	}
	certs := make([]map[string]any, 0, len(container.Certificates))
	for index, cert := range container.Certificates {
		certs = append(certs, cmsCertificateDetails(cert, index+1))
	}
	result := map[string]any{"parsed": true, "verified": false, "containerKind": "signedData", "contentTypeOID": encoding.ContentType.String(), "encapsulatedContentTypeOID": encoding.EncapsulatedContentType.String(), "contentPresent": contentAvailable, "contentSource": contentSource, "content": encoded(container.Content), "contentLength": len(container.Content), "signers": len(container.Signers), "certificateCount": len(certs), "certificates": certs, "chain": map[string]any{"status": "not-checked", "detail": "未提供信任锚；本次未验证证书链、用途及撤销状态"}, "trust": map[string]any{"status": "not-checked", "detail": "数学签名有效不等于签名者身份可信"}}
	result["contentSelection"] = map[string]any{"status": selectionStatus, "detail": selectionDetail}
	details := make([]map[string]any, 0, len(container.Signers))
	allValid := len(container.Signers) > 0 && selectionStatus == "valid"
	for index, signer := range container.Signers {
		one := *container
		one.Signers = container.Signers[index : index+1]
		pqcErr := validatePQCCMSSigners(&one)
		var actual pkcs7.SignerVerification
		if pqcErr == nil {
			actual = container.WithObserver(req.observer).VerifySignerDetailed(index, encoding, contentAvailable)
		} else {
			actual.SignatureStatus, actual.SignatureDetail = "unsupported", pqcErr.Error()
			actual.DigestStatus, actual.SigningTimeStatus = "not-checked", "not-checked"
		}
		actual.SignatureAlgorithmName = cmsSignatureName(signer.DigestEncryptionAlgorithm.Algorithm, actual.SignatureAlgorithmName)
		row := map[string]any{"index": index + 1, "subject": "", "issuer": "", "serialNumber": "", "certificateIndex": 0, "digestAlgorithm": map[string]any{"oid": signer.DigestAlgorithm.Algorithm.String(), "name": cmsDigestName(signer.DigestAlgorithm.Algorithm)}, "signatureAlgorithm": map[string]any{"oid": signer.DigestEncryptionAlgorithm.Algorithm.String(), "name": actual.SignatureAlgorithmName}, "signature": encoded(signer.EncryptedDigest), "signatureLength": len(signer.EncryptedDigest), "signedAttributes": encoded(encoding.SignerAttributes[index]), "actualSignatureInput": encoded(actual.ActualSignatureInput), "signatureInputSource": actual.SignatureInputSource, "actualSignatureInputLength": len(actual.ActualSignatureInput), "digest": map[string]any{"status": actual.DigestStatus, "detail": actual.DigestDetail, "expected": encoded(actual.ExpectedDigest), "actual": encoded(actual.ActualDigest)}, "mathematicalSignature": map[string]any{"status": actual.SignatureStatus, "detail": actual.SignatureDetail}, "attributes": map[string]any{"status": actual.AttributesStatus, "detail": actual.AttributesDetail}, "signingTime": map[string]any{"status": actual.SigningTimeStatus, "detail": actual.SigningTimeDetail}, "chain": result["chain"], "trust": result["trust"], "verified": actual.Verified}
		if actual.SignatureInputSource == "content" {
			row["actualSignatureInputLength"] = len(container.Content)
		}
		row["attributesEncoding"] = map[string]any{"status": actual.AttributesEncodingStatus, "detail": actual.AttributesEncodingDetail}
		if !actual.SigningTime.IsZero() {
			row["signingTime"].(map[string]any)["value"] = actual.SigningTime.UTC().Format(time.RFC3339)
		}
		serial := signer.IssuerAndSerialNumber.SerialNumber
		if serial != nil {
			row["serialNumber"] = serial.Text(16)
		}
		if actual.Certificate != nil {
			row["subject"], row["issuer"], row["serialNumber"] = actual.Certificate.Subject.String(), actual.Certificate.Issuer.String(), actual.Certificate.SerialNumber.Text(16)
			for i, c := range container.Certificates {
				if c == actual.Certificate {
					row["certificateIndex"] = i + 1
					break
				}
			}
		}
		issues := []string{}
		for _, detail := range []string{actual.DigestDetail, actual.SignatureDetail, actual.AttributesDetail, actual.SigningTimeDetail} {
			if detail != "" {
				issues = append(issues, detail)
			}
		}
		row["detail"] = strings.Join(issues, "；")
		details = append(details, row)
		allValid = allValid && actual.Verified
	}
	result["signerDetails"], result["verified"] = details, allValid
	if len(container.Signers) == 0 {
		result["containerKind"] = "certificateBundle"
		result["detail"] = "该PKCS#7/P7B只包含证书，没有SignerInfo；可查看证书，不能据此判断签名验证通过"
	} else if !allValid {
		result["detail"] = "签名验证未全部通过；请分别检查各签名者的原文摘要、数学签名及签名属性结果"
	} else {
		result["detail"] = "全部签名者的原文摘要与数学签名验证通过；证书链、用途及撤销状态未验证"
	}
	return result, nil
}
