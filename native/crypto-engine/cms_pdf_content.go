package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/rc4"
	"crypto/x509/pkix"
	"fmt"

	"github.com/emmansun/gmsm/padding"
	"github.com/emmansun/gmsm/pkcs"
)

// cmsPDFContentPlan validates every original algorithm parameter before the
// matching recipient is decrypted. No trial plaintext is used for selection.
func cmsPDFContentPlan(alg pkix.AlgorithmIdentifier, encrypted []byte) (func([]byte) ([]byte, error), error) {
	oid := alg.Algorithm.String()
	if oid == "1.2.840.113549.3.4" {
		// OpenSSL 3.5's CMS writer emits an empty OCTET STRING for this
		// zero-IV cipher. Accept exactly that compatibility representation,
		// in addition to absent/NULL; never ignore nonempty IV/parameters.
		if len(alg.Parameters.FullBytes) != 0 && !bytes.Equal(alg.Parameters.FullBytes, []byte{5, 0}) && !bytes.Equal(alg.Parameters.FullBytes, []byte{4, 0}) {
			return nil, fmt.Errorf("RC4参数只能省略、NULL或OpenSSL的空OCTET STRING")
		}
		if len(encrypted) != 20 && len(encrypted) != 24 {
			return nil, fmt.Errorf("PDF CMS RC4密文须为20或24字节")
		}
		return func(key []byte) ([]byte, error) {
			if len(key) < 1 || len(key) > 32 {
				return nil, fmt.Errorf("PDF CMS RC4密钥须为1..32字节")
			}
			c, err := rc4.NewCipher(key)
			if err != nil {
				return nil, err
			}
			defer c.Reset()
			plain := make([]byte, len(encrypted))
			c.XORKeyStream(plain, encrypted)
			return plain, nil
		}, nil
	}
	if oid == "1.2.840.113549.3.2" {
		var params struct {
			Version int
			IV      []byte
		}
		if err := strictDER2026(alg.Parameters.FullBytes, &params, "CMS RC2-CBC参数"); err != nil || len(params.IV) != 8 {
			return nil, fmt.Errorf("CMS RC2须提供RFC3370版本与8字节IV")
		}
		bits := 0
		switch params.Version {
		case 160:
			bits = 40
		case 120:
			bits = 64
		case 58:
			bits = 128
		default:
			return nil, fmt.Errorf("CMS RC2仅支持RFC3370明定的40/64/128有效位，版本须为160/120/58")
		}
		if len(encrypted) != 24 && len(encrypted) != 32 {
			return nil, fmt.Errorf("PDF CMS RC2密文须为24或32字节")
		}
		return func(key []byte) ([]byte, error) {
			// RFC2268/8018: supplied key bytes and effective key bits are
			// independent parameters, e.g. a 16-byte key with 64 effective bits.
			if len(key) < 1 || len(key) > 16 {
				return nil, fmt.Errorf("PDF CMS RC2实际密钥长度须为1..16字节，与有效位参数分别校验")
			}
			block, err := pkcs.NewCMSRC2Cipher(key, bits)
			if err != nil {
				return nil, err
			}
			buf := make([]byte, len(encrypted))
			cipher.NewCBCDecrypter(block, params.IV).CryptBlocks(buf, encrypted)
			defer clear(buf)
			plain, err := padding.NewPKCS7Padding(8).ConstantTimeUnpad(buf)
			if err != nil {
				return nil, fmt.Errorf("CMS RC2填充错误")
			}
			return append([]byte(nil), plain...), nil
		}, nil
	}
	ivSize := 0
	switch oid {
	case "2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.42":
		ivSize = 16
	case "1.2.840.113549.3.7", "1.3.14.3.2.7":
		ivSize = 8
	default:
		return nil, fmt.Errorf("PDF CMS内容算法不支持：%s", oid)
	}
	var iv []byte
	if err := strictDER2026(alg.Parameters.FullBytes, &iv, "CBC IV"); err != nil || len(iv) != ivSize {
		return nil, fmt.Errorf("CBC必须提供%d字节OCTET STRING IV", ivSize)
	}
	if len(encrypted) != 32 && !(ivSize == 8 && len(encrypted) == 24) {
		return nil, fmt.Errorf("PDF CBC密文须为32字节，64位分组的20字节seed使用24字节密文")
	}
	c, err := pkcs.GetCipher(alg)
	if err != nil {
		return nil, err
	}
	return func(key []byte) ([]byte, error) {
		if len(key) != c.KeySize() {
			return nil, fmt.Errorf("CMS内容密钥长度与算法不一致")
		}
		return c.Decrypt(key, &alg.Parameters, encrypted)
	}, nil
}
