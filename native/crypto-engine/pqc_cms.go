package main

import (
	"fmt"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/smx509"
)

// Match the same issuer+serial certificate that the pinned CMS verifier uses.
// Its generic SLH verification only dispatches by key family; protect the CMS
// entry point from same-length SHA2/SHAKE (or parameter-set) substitution too.
// Classical signature mappings (e.g. rsaEncryption + digestAlgorithm) retain
// the original verifier behavior. This does not verify a certificate chain.
func validatePQCCMSSigners(container *pkcs7.PKCS7) error {
	for index, signer := range container.Signers {
		var certificate *smx509.Certificate
		for _, candidate := range container.Certificates {
			identity := signer.IssuerAndSerialNumber
			if identity.SerialNumber != nil && candidate.SerialNumber != nil && candidate.SerialNumber.Cmp(identity.SerialNumber) == 0 && pkcs7.IssuerNamesEqual(candidate.RawIssuer, identity.IssuerName.FullBytes) {
				if certificate != nil {
					return fmt.Errorf("CMS 签名者 %d 的颁发者和序列号匹配多个证书，拒绝歧义", index+1)
				}
				certificate = candidate
			}
		}
		if certificate == nil {
			continue
		} // Original Verify reports missing signer.
		ai, _, err := pqcSPKI(certificate.RawSubjectPublicKeyInfo)
		if err != nil {
			return fmt.Errorf("CMS 签名者 %d SPKI：%w", index+1, err)
		}
		keyProfile := pqcAlgorithm(ai.Algorithm)
		signatureProfile := pqcAlgorithm(signer.DigestEncryptionAlgorithm.Algorithm)
		if keyProfile.Family == "ML-KEM" {
			return fmt.Errorf("CMS 签名者 %d 使用了非签名算法 ML-KEM 公钥", index+1)
		}
		if keyProfile.SignatureBytes > 0 || signatureProfile.SignatureBytes > 0 {
			if err := pqcCMSAbsentParameters(ai, signer.DigestEncryptionAlgorithm); err != nil {
				return fmt.Errorf("CMS 签名者 %d：%w", index+1, err)
			}
		}
		if (keyProfile.SignatureBytes > 0 || signatureProfile.SignatureBytes > 0) && !ai.Algorithm.Equal(signer.DigestEncryptionAlgorithm.Algorithm) {
			return fmt.Errorf("CMS 签名者 %d 的 PQC 公钥 OID 与 SignerInfo 签名 OID 不一致，不能混用参数或 SHA2/SHAKE/纯模式/预哈希模式", index+1)
		}
	}
	return nil
}
