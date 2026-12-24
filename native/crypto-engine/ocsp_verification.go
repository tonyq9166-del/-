package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"time"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/smx509"
)

type ocspBoundSingle struct {
	ID struct {
		Algorithm pkix.AlgorithmIdentifier
		NameHash  []byte
		KeyHash   []byte
		Serial    *big.Int
	}
	Status     asn1.RawValue
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"generalized,explicit,tag:0,optional"`
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

func ocspIDHash(a pkix.AlgorithmIdentifier, value []byte) ([]byte, error) {
	if len(a.Parameters.FullBytes) > 0 && !bytes.Equal(a.Parameters.FullBytes, []byte{5, 0}) {
		return nil, errors.New("CertID摘要算法参数错误")
	}
	var h hash.Hash
	switch a.Algorithm.String() {
	case "1.3.14.3.2.26":
		h = sha1.New()
	case "2.16.840.1.101.3.4.2.1":
		h = sha256.New()
	case "2.16.840.1.101.3.4.2.2":
		h = sha512.New384()
	case "2.16.840.1.101.3.4.2.3":
		h = sha512.New()
	case "1.2.156.10197.1.401":
		h = sm3.New()
	default:
		return nil, fmt.Errorf("不支持的CertID摘要算法：%s", a.Algorithm)
	}
	h.Write(value)
	return h.Sum(nil), nil
}

// The 24-hour maximum age when nextUpdate is absent and five-minute clock skew
// are this application's freshness policy, not a claimed national standard.
func verifyOCSPResponse(responseDER, targetDER, issuerDER []byte, now time.Time) (map[string]any, error) {
	auth, err := verifyOCSPAuthentication(responseDER, targetDER, issuerDER, now)
	if err != nil {
		return nil, err
	}
	target, _ := smx509.ParseCertificate(targetDER)
	issuer, _ := smx509.ParseCertificate(issuerDER)
	key, err := ocspPublicBits(issuer)
	if err != nil {
		return nil, err
	}
	var envelope ocspAuthEnvelope
	asn1.Unmarshal(responseDER, &envelope)
	var basic ocspAuthBasic
	asn1.Unmarshal(envelope.Response.Bytes, &basic)
	var matches []ocspBoundSingle
	for _, raw := range basic.Data.Responses {
		var single ocspBoundSingle
		rest, parseErr := asn1.Unmarshal(raw.FullBytes, &single)
		if parseErr != nil || len(rest) != 0 || single.ID.Serial == nil {
			return nil, errors.New("SingleResponse结构错误")
		}
		// encoding/asn1 can decode a known struct while silently ignoring extra
		// SEQUENCE members. SingleResponse is signed evidence: require the exact
		// DER structure we interpreted instead of accepting a signed prefix.
		canonicalSingle, marshalErr := asn1.Marshal(single)
		if marshalErr != nil || !bytes.Equal(canonicalSingle, raw.FullBytes) {
			return nil, errors.New("SingleResponse包含多余字段或非规范编码")
		}
		if single.ID.Serial.Cmp(target.SerialNumber) != 0 {
			continue
		}
		nameHash, err := ocspIDHash(single.ID.Algorithm, target.RawIssuer)
		if err != nil {
			return nil, err
		}
		keyHash, err := ocspIDHash(single.ID.Algorithm, key)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(nameHash, single.ID.NameHash) && bytes.Equal(keyHash, single.ID.KeyHash) {
			matches = append(matches, single)
		}
	}
	if len(matches) != 1 {
		return nil, errors.New("完整CertID未唯一匹配目标证书")
	}
	single := matches[0]
	for _, ext := range single.Extensions {
		if ext.Critical {
			return nil, fmt.Errorf("不支持的关键SingleResponse扩展：%s", ext.Id)
		}
	}
	skew := 5 * time.Minute
	if basic.Data.ProducedAt.IsZero() || basic.Data.ProducedAt.After(now.Add(skew)) || single.ThisUpdate.IsZero() || single.ThisUpdate.After(now.Add(skew)) || basic.Data.ProducedAt.Before(single.ThisUpdate.Add(-skew)) {
		return nil, errors.New("OCSP响应生成时间或thisUpdate不合理")
	}
	if single.NextUpdate.IsZero() {
		if now.Sub(single.ThisUpdate) > 24*time.Hour {
			return nil, errors.New("OCSP未提供nextUpdate，thisUpdate超过本软件24小时新鲜度策略")
		}
	} else if single.NextUpdate.Before(single.ThisUpdate) || now.After(single.NextUpdate) {
		return nil, errors.New("OCSP响应已过nextUpdate或更新时间倒置")
	}
	status, err := ocspCertificateStatus(single.Status, single.ThisUpdate, skew)
	if err != nil {
		return nil, err
	}
	return map[string]any{"signatureVerified": auth.SignatureVerified, "responderAuthorized": auth.ResponderAuthorized, "signerSubject": auth.SignerSubject, "authorization": auth.Authorization, "signatureAlgorithm": auth.SignatureAlgorithm, "certIdVerified": true, "updateVerified": true, "certStatus": status, "thisUpdate": single.ThisUpdate.UTC().Format(time.RFC3339), "producedAt": basic.Data.ProducedAt.UTC().Format(time.RFC3339), "scope": "provided-issuer", "freshnessPolicy": "5min-clock-skew; absent-nextUpdate-max-age-24h"}, nil
}

func handleOCSPVerify(req request) (map[string]any, error) {
	response, err := decode(req.Input, "OCSP响应")
	if err != nil {
		return nil, err
	}
	target, err := decode(req.Certificate, "目标证书")
	if err != nil {
		return nil, err
	}
	issuer, err := decode(req.IssuerCertificate, "直接签发者证书")
	if err != nil {
		return nil, err
	}
	verificationTime := time.Now().UTC()
	if req.VerificationTime != "" {
		verificationTime, err = time.Parse(time.RFC3339Nano, req.VerificationTime)
		if err != nil || verificationTime.IsZero() {
			return nil, errors.New("OCSP复核时间必须是含时区的有效RFC3339时间")
		}
	}
	result, err := verifyOCSPResponse(response, target, issuer, verificationTime)
	if err != nil {
		return nil, err
	}
	result["verificationTime"] = verificationTime.UTC().Format(time.RFC3339Nano)
	result["clockSkewSeconds"] = 300
	result["absentNextUpdateMaxAgeSeconds"] = 86400
	result["nextUpdateGraceSeconds"] = 0
	return result, nil
}
