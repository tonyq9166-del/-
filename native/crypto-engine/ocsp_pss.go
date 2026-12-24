package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
)

// The native x509 verifier supports the SHA-2 PSS profiles with equal message
// and MGF1 hashes, digest-sized salt and trailerField=1. Reject other profiles
// explicitly instead of discarding parameters or selecting ordinary RSA.
type ocspPSSParameters struct {
	Hash         pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	MGF          pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
	SaltLength   int                      `asn1:"explicit,tag:2"`
	TrailerField int                      `asn1:"optional,explicit,tag:3,default:1"`
}

func ocspPSSAlgorithm(der []byte) (x509.SignatureAlgorithm, error) {
	failure := errors.New("不支持或无效的RSA-PSS参数：支持SHA-256/384/512、同摘要MGF1、摘要等长盐及trailerField=1")
	var p ocspPSSParameters
	rest, err := asn1.Unmarshal(der, &p)
	if err != nil || len(rest) != 0 {
		return 0, failure
	}
	canonical, err := asn1.Marshal(p)
	if err != nil || !bytes.Equal(canonical, der) {
		return 0, failure
	}
	if p.MGF.Algorithm.String() != "1.2.840.113549.1.1.8" || p.TrailerField != 1 {
		return 0, failure
	}
	var mgfHash pkix.AlgorithmIdentifier
	rest, err = asn1.Unmarshal(p.MGF.Parameters.FullBytes, &mgfHash)
	if err != nil || len(rest) != 0 {
		return 0, failure
	}
	canonical, err = asn1.Marshal(mgfHash)
	if err != nil || !bytes.Equal(canonical, p.MGF.Parameters.FullBytes) || !mgfHash.Algorithm.Equal(p.Hash.Algorithm) {
		return 0, failure
	}
	for _, a := range []pkix.AlgorithmIdentifier{p.Hash, mgfHash} {
		if len(a.Parameters.FullBytes) != 0 && !bytes.Equal(a.Parameters.FullBytes, asn1.NullBytes) {
			return 0, failure
		}
	}
	switch {
	case p.Hash.Algorithm.String() == "2.16.840.1.101.3.4.2.1" && p.SaltLength == 32:
		return x509.SHA256WithRSAPSS, nil
	case p.Hash.Algorithm.String() == "2.16.840.1.101.3.4.2.2" && p.SaltLength == 48:
		return x509.SHA384WithRSAPSS, nil
	case p.Hash.Algorithm.String() == "2.16.840.1.101.3.4.2.3" && p.SaltLength == 64:
		return x509.SHA512WithRSAPSS, nil
	default:
		return 0, failure
	}
}
