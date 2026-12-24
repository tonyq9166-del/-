package main

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"errors"

	"github.com/emmansun/gmsm/mldsa"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/slhdsa"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// Select from the actual signing key, never the certificate issuer's algorithm.
// The library's implicit SHA-1 default must not decide new CMS signatures.
func cmsSigningDigest(cert *smx509.Certificate, key crypto.PrivateKey) (asn1.ObjectIdentifier, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("私钥不支持签名")
	}
	public, err := smx509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, err
	}
	expected, err := smx509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(public, expected) {
		return nil, errors.New("签名证书与私钥不匹配")
	}
	switch key.(type) {
	case *sm2.PrivateKey:
		return pkcs7.OIDDigestAlgorithmSM3, nil
	case *mldsa.PrivateKey44, *mldsa.PrivateKey65, *mldsa.PrivateKey87, *slhdsa.PrivateKey:
		// Content digest only; pure PQC signatures still sign the CMS attributes.
		return pkcs7.OIDDigestAlgorithmSHA512, nil
	default:
		return pkcs7.OIDDigestAlgorithmSHA256, nil
	}
}
