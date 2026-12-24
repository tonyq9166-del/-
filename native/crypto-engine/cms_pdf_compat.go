package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"fmt"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/smx509"
	"golang.org/x/crypto/cryptobyte"
)

func cmsPDFMatchIdentifier(rid asn1.RawValue, cert *smx509.Certificate, ski bool) (bool, string, error) {
	if ski {
		if rid.Class != 2 || rid.Tag != 0 {
			return false, "", fmt.Errorf("收件人SKI标签错误")
		}
		id := rid.Bytes
		if rid.IsCompound {
			node, err := cmsPDFBER(rid.FullBytes)
			if err != nil {
				return false, "", err
			}
			// RFC5652 RecipientKeyIdentifier adds optional date/other. Unsupported
			// selection constraints are never silently discarded.
			if len(node.children) != 1 || node.children[0].tag != 4 {
				return false, "", fmt.Errorf("KARI当前仅支持不带date/other的RecipientKeyIdentifier")
			}
			id = node.children[0].body
		}
		if len(id) < 1 || len(id) > 128 {
			return false, "", fmt.Errorf("收件人SKI须为1..128字节")
		}
		return len(cert.SubjectKeyId) > 0 && bytes.Equal(id, cert.SubjectKeyId), "subjectKeyIdentifier", nil
	}
	var id cmsPDFIssuerSerial
	if strictDER2026(rid.FullBytes, &id, "issuerAndSerialNumber") != nil || id.Serial == nil || id.Serial.Sign() <= 0 || id.Issuer.Class != 0 || id.Issuer.Tag != 16 || !id.Issuer.IsCompound {
		return false, "", fmt.Errorf("收件人issuerAndSerialNumber错误")
	}
	var name []cmsPDFRDNSET
	if err := strictDER2026(id.Issuer.FullBytes, &name, "收件人Issuer"); err != nil {
		return false, "", err
	}
	if _, err := smx509.ParseName(cryptobyte.String(id.Issuer.FullBytes)); err != nil {
		return false, "", fmt.Errorf("收件人Issuer属性编码错误：%w", err)
	}
	return id.Serial.Cmp(cert.SerialNumber) == 0 && pkcs7.IssuerNamesEqual(id.Issuer.FullBytes, cert.RawIssuer), "issuerAndSerialNumber", nil
}

func cmsPDFParseKeyTrans(n cmsPDFBERNode) (cmsPDFRecipientRaw, error) {
	var r cmsPDFRecipientRaw
	if n.tag != 48 || len(n.children) != 4 {
		return r, fmt.Errorf("KeyTransRecipientInfo必须恰有四字段")
	}
	if err := cmsPDFNodeDecode(n.children[0], &r.Version, "KeyTrans版本"); err != nil {
		return r, err
	}
	if err := cmsPDFNodeDecode(n.children[1], &r.Identifier, "KeyTrans标识"); err != nil {
		return r, err
	}
	if err := cmsPDFNodeDecode(n.children[2], &r.KeyEncryptionAlgorithm, "KeyTrans算法"); err != nil {
		return r, err
	}
	encrypted, err := cmsPDFBEROctets(n.children[3], 4, 1024)
	if err != nil {
		return r, err
	}
	r.EncryptedKey = encrypted
	return r, nil
}

// This is a bounded PDF seed/rights unwrapping command, not a general CMS
// decryption oracle. Explicit crypt filters can carry a 20-byte seed alone;
// default PDF filters carry the seed plus four original permission bytes.
func handleCMSEnvelopedPDF(req request) (map[string]any, error) {
	if req.Command != "cmsEnvelopedDecrypt" || req.Purpose != "pdf-pubsec" {
		return nil, fmt.Errorf("CMS解封仅支持cmsEnvelopedDecrypt/pdf-pubsec用途")
	}
	original, err := cmsPDFDecode(req.Ciphertext, "CMS封套")
	if err != nil {
		return nil, err
	}
	envelope, err := cmsPDFParseEnvelope(original)
	if err != nil {
		return nil, fmt.Errorf("CMS封套结构错误：%w", err)
	}
	certDER, err := cmsPDFMaterial(req.Certificate, "收件人证书", "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := smx509.ParseCertificate(certDER)
	if err != nil || !bytes.Equal(cert.Raw, certDER) {
		return nil, fmt.Errorf("无法解析单一收件人证书")
	}
	keyDER, err := cmsPDFMaterial(req.PrivateKey, "收件人私钥", "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	var rsaKey *rsa.PrivateKey
	var ecKey *ecdh.PrivateKey
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
		rsaKey, err = cmsPDFPrivateKey(keyDER)
		if err != nil {
			return nil, err
		}
		if pub.E != rsaKey.E || pub.N.Cmp(rsaKey.N) != 0 {
			return nil, fmt.Errorf("RSA私钥与收件人证书不匹配")
		}
	} else {
		ecKey, err = cmsPDFECPrivateKey(keyDER)
		if err != nil {
			return nil, err
		}
		if err = cmsPDFCertECDH(cert, ecKey); err != nil {
			return nil, err
		}
	}
	matched := -1
	matchedKey := -1
	var selectedOpts crypto.DecrypterOpts
	var selectedEncrypted []byte
	var selectedAgree cmsPDFKeyAgree
	selectedDescription, selectedIdentifier, selectedOID := "", "", ""
	needsV2 := false
	selectRecipient := func(i, j int, id string, encrypted []byte, oid string) error {
		if matched != -1 {
			return fmt.Errorf("存在多个精确匹配的收件人，无法唯一选择")
		}
		matched = i
		matchedKey = j
		selectedIdentifier = id
		selectedEncrypted = encrypted
		selectedOID = oid
		return nil
	}
	for i, node := range envelope.recipients {
		switch node.tag {
		case 48:
			recipient, e := cmsPDFParseKeyTrans(node)
			if e != nil {
				return nil, e
			}
			ski := recipient.Identifier.Class == 2 && recipient.Identifier.Tag == 0 && !recipient.Identifier.IsCompound
			if (ski && recipient.Version != 2) || (!ski && recipient.Version != 0) {
				return nil, fmt.Errorf("KeyTrans版本与收件人标识不一致")
			}
			needsV2 = needsV2 || ski
			matches, id, e := cmsPDFMatchIdentifier(recipient.Identifier, cert, ski)
			if e != nil {
				return nil, e
			}
			opts, description, e := cmsPDFKeyOptions(recipient.KeyEncryptionAlgorithm)
			if e != nil {
				return nil, e
			}
			if len(recipient.EncryptedKey) < 128 || len(recipient.EncryptedKey) > 1024 {
				return nil, fmt.Errorf("KeyTrans加密密钥超出RSA实现长度")
			}
			if matches {
				if rsaKey == nil {
					return nil, fmt.Errorf("精确匹配的RSA KeyTrans不能使用EC私钥")
				}
				if e = selectRecipient(i, -1, id, recipient.EncryptedKey, recipient.KeyEncryptionAlgorithm.Algorithm.String()); e != nil {
					return nil, e
				}
				selectedOpts = opts
				selectedDescription = description
			}
		case 161:
			needsV2 = true
			kari, e := cmsPDFParseKeyAgree(node)
			if e != nil {
				return nil, fmt.Errorf("收件人%d：%w", i, e)
			}
			for j, item := range kari.keys {
				matches, id, e := cmsPDFMatchIdentifier(item.identifier, cert, item.identifier.Class == 2 && item.identifier.Tag == 0 && item.identifier.IsCompound)
				if e != nil {
					return nil, e
				}
				if matches {
					if ecKey == nil {
						return nil, fmt.Errorf("精确匹配的ECDH KeyAgree不能使用RSA私钥")
					}
					if e = selectRecipient(i, j, id, item.encrypted, kari.algorithm.Algorithm.String()); e != nil {
						return nil, e
					}
					selectedAgree = kari
				}
			}
		default:
			return nil, fmt.Errorf("仅支持RSA KeyTrans或RFC5753 ECDH KeyAgree收件人，实际标签0x%02x", node.tag)
		}
	}
	expectedVersion := 0
	if needsV2 {
		expectedVersion = 2
	}
	if envelope.version != expectedVersion {
		return nil, fmt.Errorf("EnvelopedData版本与实际收件人种类不一致，应为%d", expectedVersion)
	}
	eci := envelope.eci
	if !eci.Type.Equal(pkcs7.OIDData) {
		return nil, fmt.Errorf("CMS内部内容类型必须为id-data")
	}
	decryptContent, err := cmsPDFContentPlan(eci.Algorithm, eci.Content.Bytes)
	if err != nil {
		return nil, err
	}
	if matched == -1 {
		return nil, fmt.Errorf("CMS_RECIPIENT_NOT_FOUND: 没有精确匹配证书Issuer/序列号或SKI的收件人")
	}
	var contentKey []byte
	var buffered []observer.Step
	var execution *[]observer.Step
	if req.observer != nil {
		execution = &buffered
	}
	if matchedKey < 0 {
		if len(selectedEncrypted) != rsaKey.Size() {
			return nil, fmt.Errorf("匹配收件人的加密密钥长度必须等于RSA模数长度")
		}
		contentKey, err = rsaKey.Decrypt(rand.Reader, selectedEncrypted, selectedOpts)
	} else {
		contentKey, selectedDescription, err = cmsPDFECDHUnwrap(selectedAgree, ecKey, selectedEncrypted, execution)
	}
	if err != nil {
		return nil, fmt.Errorf("CMS收件人密钥解封失败：%w", err)
	}
	defer clear(contentKey)
	plain, err := decryptContent(contentKey)
	if err != nil {
		return nil, fmt.Errorf("CMS收件人解封失败")
	}
	defer clear(plain)
	if len(plain) != 20 && len(plain) != 24 {
		size := len(plain)
		clear(plain)
		return nil, fmt.Errorf("PDF收件人解封内容必须为20字节seed或24字节seed+权限，实际%d字节", size)
	}
	for _, step := range buffered {
		observer.Emit(req.observer, step)
	}
	values := []observer.Value{observer.Bytes("实际20字节seed", plain[:20]), observer.Text("密钥加密算法", selectedDescription), observer.Text("收件人标识", selectedIdentifier), observer.Text("内容加密算法", eci.Algorithm.Algorithm.String()), observer.Bytes("实际内容密钥CEK", contentKey), observer.Bytes("原始内容密文", eci.Content.Bytes), observer.Text("完整性保护", "false"), observer.Text("证书信任已检查", "false")}
	if len(plain) == 24 {
		values = append(values, observer.Bytes("实际4字节权限原始字节", plain[20:]))
	} else {
		values = append(values, observer.Text("权限字节", "此显式过滤器收件人仅含seed，无权限字节；由PDF过滤器层校验使用条件"))
	}
	observer.Emit(req.observer, observer.Step{Title: "PDF收件人实际解封", Formula: "CEK=RSA.Decrypt(encryptedKey,AlgorithmIdentifier)或AES-Unwrap(X9.63-KDF(ECDH(d,Q),SharedInfo),encryptedKey); payload=ContentCipher.Decrypt(CEK,parameters,ciphertext); seed=payload[0:20]", Principle: "只解封本次精确匹配的原始收件人；RSA/OAEP或ECDH/KDF/密钥解包及内容解密均来自本次真实运算。BER只解析原封套容器与字节片段，不改写原始CMS/PDF签名字节。支持的CBC/RC4内容算法不认证内容；AES-wrap校验只保护CEK，不代表文档完整性或证书可信。", Values: values})
	return map[string]any{"content": encoded(plain), "outputBytes": len(plain), "recipientCount": len(envelope.recipients), "matchedRecipient": matched, "keyEncryptionAlgorithm": selectedOID, "keyEncryptionParameters": selectedDescription, "recipientIdentifier": selectedIdentifier, "contentEncryptionAlgorithm": eci.Algorithm.Algorithm.String(), "trustChecked": false, "integrityProtected": false}, nil
}
