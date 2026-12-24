package main

// OCSP response authentication. This verifies the signed ResponseData and a
// direct issuer/delegated responder relationship, NOT an operating-system trust
// chain, responder revocation status, CertID, or freshness of SingleResponses.
import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/emmansun/gmsm/smx509"
)

type ocspAuthEnvelope struct {
	Status   asn1.Enumerated
	Response struct {
		Type  asn1.ObjectIdentifier
		Bytes []byte
	} `asn1:"explicit,tag:0,optional"`
}

type ocspAuthData struct {
	Raw        asn1.RawContent
	Version    int `asn1:"optional,default:0,explicit,tag:0"`
	Responder  asn1.RawValue
	ProducedAt time.Time `asn1:"generalized"`
	Responses  []asn1.RawValue
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type ocspAuthBasic struct {
	Data         ocspAuthData
	Algorithm    pkix.AlgorithmIdentifier
	Signature    asn1.BitString
	Certificates []asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type ocspAuthentication struct {
	SignatureVerified   bool   `json:"signatureVerified"`
	ResponderAuthorized bool   `json:"responderAuthorized"`
	SignerSubject       string `json:"signerSubject"`
	Authorization       string `json:"authorization"`
	SignatureAlgorithm  string `json:"signatureAlgorithm"`
}

func ocspSignatureAlgorithm(a pkix.AlgorithmIdentifier) (x509.SignatureAlgorithm, error) {
	if a.Algorithm.String() == "1.2.840.113549.1.1.10" {
		return ocspPSSAlgorithm(a.Parameters.FullBytes)
	}
	algorithms := map[string]x509.SignatureAlgorithm{
		"1.2.840.113549.1.1.5":  x509.SHA1WithRSA,
		"1.2.840.113549.1.1.11": x509.SHA256WithRSA,
		"1.2.840.113549.1.1.12": x509.SHA384WithRSA,
		"1.2.840.113549.1.1.13": x509.SHA512WithRSA,
		"1.2.840.10045.4.3.2":   x509.ECDSAWithSHA256,
		"1.2.840.10045.4.3.3":   x509.ECDSAWithSHA384,
		"1.2.840.10045.4.3.4":   x509.ECDSAWithSHA512,
		"1.2.156.10197.1.501":   smx509.SM2WithSM3,
		"1.3.101.112":           x509.PureEd25519,
	}
	algorithm, ok := algorithms[a.Algorithm.String()]
	if !ok {
		return 0, fmt.Errorf("不支持的OCSP签名算法：%s", a.Algorithm)
	}
	// Do not silently ignore supplied algorithm parameters. PSS needs separate
	// parameter decoding and is deliberately not mapped to PKCS#1 v1.5.
	if len(a.Parameters.FullBytes) != 0 && !bytes.Equal(a.Parameters.FullBytes, []byte{5, 0}) {
		return 0, errors.New("不支持的OCSP签名算法参数")
	}
	if algorithm == x509.PureEd25519 && len(a.Parameters.FullBytes) != 0 {
		return 0, errors.New("Ed25519签名算法参数必须省略")
	}
	return algorithm, nil
}

func ocspPublicBits(c *smx509.Certificate) ([]byte, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) != 0 || spki.Key.BitLength != 8*len(spki.Key.Bytes) {
		return nil, errors.New("响应者公钥结构错误")
	}
	return spki.Key.Bytes, nil
}

func ocspResponderMatches(id asn1.RawValue, c *smx509.Certificate) bool {
	if id.Class != 2 || !id.IsCompound {
		return false
	}
	if id.Tag == 1 {
		return bytes.Equal(id.Bytes, c.RawSubject)
	}
	if id.Tag != 2 {
		return false
	}
	var keyHash []byte
	rest, err := asn1.Unmarshal(id.Bytes, &keyHash)
	if err != nil || len(rest) != 0 {
		return false
	}
	key, err := ocspPublicBits(c)
	if err != nil {
		return false
	}
	// RFC 6960 ResponderID.byKey is specifically SHA-1, independent of CertID.
	h := sha1.Sum(key)
	return bytes.Equal(keyHash, h[:])
}

func verifyOCSPAuthentication(responseDER, targetDER, issuerDER []byte, now time.Time) (*ocspAuthentication, error) {
	if len(responseDER) == 0 || len(responseDER) > 16<<20 {
		return nil, errors.New("OCSP响应为空或超过16MiB")
	}
	target, err := smx509.ParseCertificate(targetDER)
	if err != nil {
		return nil, fmt.Errorf("目标证书：%w", err)
	}
	issuer, err := smx509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, fmt.Errorf("签发者证书：%w", err)
	}
	if !bytes.Equal(target.RawIssuer, issuer.RawSubject) {
		return nil, errors.New("目标证书签发者名称不匹配")
	}
	if err = target.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("目标证书签发关系验证失败：%w", err)
	}
	var envelope ocspAuthEnvelope
	rest, err := asn1.Unmarshal(responseDER, &envelope)
	if err != nil || len(rest) != 0 || envelope.Status != 0 || !envelope.Response.Type.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}) {
		return nil, errors.New("不是成功的BasicOCSPResponse")
	}
	var basic ocspAuthBasic
	rest, err = asn1.Unmarshal(envelope.Response.Bytes, &basic)
	if err != nil || len(rest) != 0 || basic.Data.Version != 0 || len(basic.Data.Responses) == 0 || len(basic.Signature.Bytes) == 0 || basic.Signature.BitLength != 8*len(basic.Signature.Bytes) {
		return nil, errors.New("BasicOCSPResponse结构错误")
	}
	// encoding/asn1 tolerates extra SEQUENCE fields, including data after an
	// AlgorithmIdentifier parameter. Do not let ignored bytes change semantics.
	canonicalBasic, marshalErr := asn1.Marshal(basic)
	if marshalErr != nil || !bytes.Equal(canonicalBasic, envelope.Response.Bytes) {
		return nil, errors.New("BasicOCSPResponse包含多余字段或非规范编码")
	}
	for _, ext := range basic.Data.Extensions {
		if ext.Critical {
			return nil, fmt.Errorf("不支持的关键OCSP扩展：%s", ext.Id)
		}
	}
	algorithm, err := ocspSignatureAlgorithm(basic.Algorithm)
	if err != nil {
		return nil, err
	}
	candidates := []*smx509.Certificate{issuer}
	for _, raw := range basic.Certificates {
		candidate, parseErr := smx509.ParseCertificate(raw.FullBytes)
		if parseErr != nil {
			return nil, fmt.Errorf("响应内嵌证书：%w", parseErr)
		}
		candidates = append(candidates, candidate)
	}
	for _, signer := range candidates {
		if !ocspResponderMatches(basic.Data.Responder, signer) {
			continue
		}
		if now.Before(signer.NotBefore) || now.After(signer.NotAfter) || basic.Data.ProducedAt.Before(signer.NotBefore) || basic.Data.ProducedAt.After(signer.NotAfter) {
			continue
		}
		if len(signer.UnhandledCriticalExtensions) > 0 {
			continue
		}
		authorization := "issuer"
		if !bytes.Equal(signer.Raw, issuer.Raw) {
			authorization = "direct-delegation"
			if !bytes.Equal(signer.RawIssuer, issuer.RawSubject) || signer.CheckSignatureFrom(issuer) != nil {
				continue
			}
			eku := false
			for _, usage := range signer.ExtKeyUsage {
				if usage == smx509.ExtKeyUsageOCSPSigning {
					eku = true
				}
			}
			if !eku {
				continue
			}
		}
		// Absent KeyUsage is unrestricted; a present extension must permit signing.
		keyUsagePresent := false
		for _, ext := range signer.Extensions {
			if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
				keyUsagePresent = true
			}
		}
		if keyUsagePresent && signer.KeyUsage&smx509.KeyUsageDigitalSignature == 0 {
			continue
		}
		if signer.CheckSignature(algorithm, basic.Data.Raw, basic.Signature.Bytes) != nil {
			continue
		}
		return &ocspAuthentication{true, true, signer.Subject.String(), authorization, basic.Algorithm.Algorithm.String()}, nil
	}
	return nil, errors.New("OCSP响应签名或响应者直接授权验证失败")
}
