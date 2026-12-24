package main

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
)

// Called only for a recognized PQC signature/public-key profile, not RSA/EC.
// RFC 9882 section 2 and RFC 9814 sections 3/4 require absent parameters.
// In particular, NULL is not equivalent to absent. Check this at the CMS entry
// point as well as the separate certificate-inspection entry point; matching
// OIDs alone does not validate the whole AlgorithmIdentifier.
// This is a wire-profile check, not signature mathematics or a trust verdict.
func pqcCMSAbsentParameters(key, signature pkix.AlgorithmIdentifier) error {
	absent := func(v asn1.RawValue) bool {
		return len(v.FullBytes) == 0 && len(v.Bytes) == 0 && v.Class == 0 && v.Tag == 0 && !v.IsCompound
	}
	if !absent(key.Parameters) || !absent(signature.Parameters) {
		return errors.New("CMS PQC公钥和签名AlgorithmIdentifier的参数必须缺省，NULL也不允许；未忽略参数")
	}
	return nil
}
