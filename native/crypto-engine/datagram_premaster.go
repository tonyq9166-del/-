package main

// Offline captured-key recovery only. RFC 5246 7.4.7.1 / 8.1.1;
// GB/T 38636-2020 6.4.5.8, referenced by GM/T 0128-2023.
// A matching certificate and a 48-byte PMS do not authenticate a session.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func datagramPremasterMaterial(value string, limit int) ([]byte, error) {
	if value == "" || len(value) > base64.StdEncoding.EncodedLen(limit) {
		return nil, errors.New("捕获握手材料为空或超过长度上限")
	}
	a, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(a) == 0 || len(a) > limit {
		return nil, errors.New("捕获握手材料不是范围内的完整Base64字节")
	}
	return a, nil
}

func handleDatagramPremaster(req request) (map[string]any, error) {
	if req.ParameterSet == "SM9" || req.Purpose == "dtlcp-sm9-gmt0024" {
		return handleDatagramSM9Premaster(req)
	}
	version, err := hex.DecodeString(req.Context)
	if err != nil || len(version) != 2 || hex.EncodeToString(version) != req.Context ||
		!(req.Purpose == "dtls-premaster" && (req.Context == "fefd" || req.Context == "feff") || req.Purpose == "dtlcp-premaster" && req.Context == "0101" || req.Purpose == "tls-premaster" && req.Context == "0303" || req.Purpose == "tlcp-premaster" && req.Context == "0101") ||
		!(req.ParameterSet == "RSA" || req.ParameterSet == "SM2" && (req.Purpose == "dtlcp-premaster" || req.Purpose == "tlcp-premaster")) {
		return nil, errors.New("预主密钥解封需要明确的TLS1.2/TLCP1.1或DTLS/DTLCP版本及RSA/SM2静态加密套件")
	}
	certDER, err := datagramPremasterMaterial(req.Certificate, 128*1024)
	if err != nil {
		return nil, err
	}
	keyDER, err := datagramPremasterMaterial(req.PrivateKey, 128*1024)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	ciphertext, err := datagramPremasterMaterial(req.Ciphertext, 16*1024)
	if err != nil {
		return nil, err
	}
	cert, err := smx509.ParseCertificate(certDER)
	if err != nil || !capturedCertificateAllows(cert, x509.KeyUsageKeyEncipherment) {
		return nil, errors.New("需要实际捕获的服务端加密证书；证书格式或密钥用途不符")
	}
	private, err := parsePrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	var plain []byte
	defer func() { clear(plain) }()
	if req.ParameterSet == "RSA" {
		key, ok := private.(*rsa.PrivateKey)
		pub, certOK := cert.PublicKey.(*rsa.PublicKey)
		if !ok || !certOK || key.N.BitLen() < 1024 || key.N.BitLen() > 8192 || key.E != pub.E || key.N.Cmp(pub.N) != 0 || key.Validate() != nil {
			return nil, errors.New("RSA私钥与该会话服务端加密证书不匹配，或密钥无效")
		}
		if len(ciphertext) != key.Size() {
			return nil, errors.New("RSA密文长度与捕获证书模数不符")
		}
		plain, err = rsa.DecryptPKCS1v15(rand.Reader, key, ciphertext)
	} else {
		key, ok := private.(*sm2.PrivateKey)
		pub, certOK := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || !certOK || !key.PublicKey.Equal(pub) {
			return nil, errors.New("SM2私钥与该会话服务端加密证书不匹配")
		}
		// ASN.1 SM2Cipher (GB/T 35276) or uncompressed C1||C3||C2
		// (GB/T 32918.4). Never try the ambiguous historical C1||C2||C3.
		if ciphertext[0] == 0x30 {
			if cmsPDFCheckDER(ciphertext, 0) != nil {
				return nil, errors.New("SM2加密PMS不是完整规范DER")
			}
			plain, err = key.Decrypt(rand.Reader, ciphertext, sm2.ASN1DecrypterOpts)
		} else if ciphertext[0] == 4 && len(ciphertext) == 65+32+48 {
			plain, err = key.Decrypt(rand.Reader, ciphertext, sm2.NewPlainDecrypterOpts(sm2.C1C3C2))
		} else {
			return nil, errors.New("不支持此SM2加密PMS编码；需要SM2Cipher DER或未压缩C1C3C2")
		}
	}
	if err != nil || len(plain) != 48 || !bytes.Equal(plain[:2], version) {
		return nil, errors.New("预主密钥解封失败；密文、私钥、长度或ClientHello版本不匹配，未返回候选值")
	}
	// Intentionally do not attach req.observer. The UI buffers its own actual
	// unwrapping result until BOTH authenticated Finished values have passed.
	return map[string]any{"output": encoded(plain), "algorithm": req.ParameterSet, "certificateMatched": true, "trustChecked": false, "sessionAuthenticated": false}, nil
}

// Absence of KeyUsage does not constrain the key. An explicit all-zero
// extension is not absence (RFC5280 4.2.1.3) and must never permit recovery.
func capturedCertificateAllows(cert *smx509.Certificate, usage x509.KeyUsage) bool {
	if cert == nil {
		return false
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 15}) {
			return cert.KeyUsage&usage != 0
		}
	}
	return true
}
