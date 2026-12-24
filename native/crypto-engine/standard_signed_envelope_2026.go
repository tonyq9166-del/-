package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

type sm2Signer2026 struct {
	Version    int
	Identity   auth2026Identity
	Digest     pkix.AlgorithmIdentifier
	Attributes []auth2026Attribute `asn1:"optional,tag:0,set"`
	Algorithm  pkix.AlgorithmIdentifier
	Signature  []byte
	Unsigned   []auth2026Attribute `asn1:"optional,tag:1,set"`
}
type sm2SignedBody2026 struct {
	Version      int
	Digests      []pkix.AlgorithmIdentifier `asn1:"set"`
	Content      sm9Encap2026
	Certificates asn1.RawValue   `asn1:"optional,tag:0"`
	Revocations  asn1.RawValue   `asn1:"optional,tag:1"`
	Signers      []sm2Signer2026 `asn1:"set"`
}
type sm2SignedEnvelope2026 struct {
	Version      int
	Recipients   []auth2026Recipient        `asn1:"set"`
	Digests      []pkix.AlgorithmIdentifier `asn1:"set"`
	Content      auth2026Content
	Certificates asn1.RawValue   `asn1:"optional,tag:0"`
	Revocations  asn1.RawValue   `asn1:"optional,tag:1"`
	Signers      []sm2Signer2026 `asn1:"set"`
}
type sm9SignedEnvelope2026 struct {
	Version              int
	Recipients           []sm9Recipient2026         `asn1:"set"`
	Digests              []pkix.AlgorithmIdentifier `asn1:"set"`
	Content              sm9EncryptedContent2026
	IdentityApplications asn1.RawValue   `asn1:"optional,tag:0"`
	Revocations          asn1.RawValue   `asn1:"optional,tag:1"`
	Signers              []sm9Signer2026 `asn1:"set"`
}

func containerCertificate2026(value, label string) (*smx509.Certificate, error) {
	der, e := decode(value, label)
	if e != nil {
		return nil, e
	}
	cert, e := smx509.ParseCertificate(der)
	if e != nil {
		return nil, fmt.Errorf("%s解析失败: %w", label, e)
	}
	if !sm2.IsSM2PublicKey(cert.PublicKey) {
		return nil, fmt.Errorf("%s必须使用SM2公钥", label)
	}
	return cert, nil
}
func containerSM2Private2026(value, label string) (*sm2.PrivateKey, error) {
	der, e := decode(value, label)
	if e != nil {
		return nil, e
	}
	defer clear(der)
	if len(der) == 32 {
		return sm2.NewPrivateKey(der)
	}
	key, e := parsePrivateKey(der)
	if e != nil {
		return nil, e
	}
	private, ok := key.(*sm2.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s必须是SM2私钥", label)
	}
	return private, nil
}
func containerIV2026(req request) ([]byte, error) {
	if req.IV == "" {
		return nil, nil
	}
	return decode(req.IV, "IV/Nonce")
}

func handleSM2SignedEnvelope2026(req request) (map[string]any, error) {
	if req.ContainerVersion != 0 && req.ContainerVersion != 1 {
		return nil, fmt.Errorf("SM2 SignedAndEnvelopedData版本应为1")
	}
	cert, e := containerCertificate2026(req.Certificate, "用户证书")
	if e != nil {
		return nil, e
	}
	key, e := containerSM2Private2026(req.PrivateKey, "用户私钥")
	if e != nil {
		return nil, e
	}
	if _, e = cmsSigningDigest(cert, key); e != nil {
		return nil, e
	}
	format := containerFormat2026("SM2", "SignedAndEnvelopedData")
	if req.Purpose == "signed-envelope-create" {
		recipient, e := containerCertificate2026(req.RecipientCertificate, "接收者证书")
		if e != nil {
			return nil, e
		}
		plain, e := containerInput2026(req)
		if e != nil {
			return nil, e
		}
		// Sign once with the existing standards-based production SM2 signer.
		// Its original DER attributes/signature are carried over unchanged.
		signed, e := sm2Signed2026Observed(plain, cert, key, false, req.observer)
		if e != nil {
			return nil, e
		}
		inner, e := openContentInfo2026(signed, pkcs7.SM2OIDSignedData)
		if e != nil {
			return nil, e
		}
		var sig sm2SignedBody2026
		if e = strictDER2026(inner, &sig, "SM2 SignedData"); e != nil {
			return nil, e
		}
		cek := make([]byte, 16)
		defer clear(cek)
		if _, e = rand.Read(cek); e != nil {
			return nil, e
		}
		iv, e := containerIV2026(req)
		if e != nil {
			return nil, e
		}
		alg, ct, e := encryptContent2026(plain, cek, req.Context, iv)
		if e != nil {
			return nil, e
		}
		wrapped, e := sm2.EncryptASN1WithObserver(rand.Reader, recipient.PublicKey.(*ecdsa.PublicKey), cek, req.observer)
		if e != nil {
			return nil, e
		}
		body := sm2SignedEnvelope2026{Version: 1, Recipients: []auth2026Recipient{{Version: 1, Identity: auth2026Identity{Issuer: asn1.RawValue{FullBytes: recipient.RawIssuer}, Serial: recipient.SerialNumber}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDKeyEncryptionAlgorithmSM2}, Key: wrapped}}, Digests: sig.Digests, Content: auth2026Content{Type: pkcs7.SM2OIDData, Algorithm: alg, Encrypted: ct}, Certificates: sig.Certificates, Signers: sig.Signers}
		der, e := wrapContentInfo2026(pkcs7.SM2OIDSignedEnvelopedData, body)
		if e != nil {
			return nil, e
		}
		return map[string]any{"ciphertext": encoded(der), "format": format, "version": 1, "signatureVerified": true, "signatureCount": len(sig.Signers), "trustChecked": false, "protectedScope": "plaintext", "authenticated": !alg.Algorithm.Equal(sm4CBCOID2026), "structureChecked": true}, nil
	}
	der, e := decode(req.Ciphertext, "SM2签名及数字信封")
	if e != nil {
		return nil, e
	}
	inner, e := openContentInfo2026(der, pkcs7.SM2OIDSignedEnvelopedData)
	if e != nil {
		return nil, e
	}
	var body sm2SignedEnvelope2026
	if e = strictDER2026(inner, &body, "SM2 SignedAndEnvelopedData"); e != nil {
		return nil, e
	}
	if body.Version != 1 || len(body.Recipients) == 0 || len(body.Signers) == 0 || !body.Content.Type.Equal(pkcs7.SM2OIDData) {
		return nil, fmt.Errorf("SM2签名信封版本、接收者、签名者或内容类型错误")
	}
	if len(body.Digests) != 1 || !body.Digests[0].Algorithm.Equal(pkcs7.OIDDigestAlgorithmSM3) {
		return nil, fmt.Errorf("SM2签名信封摘要集合应为SM3")
	}
	for _, s := range body.Signers {
		if s.Version != 2 || !s.Digest.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSM3) || !s.Algorithm.Algorithm.Equal(pkcs7.OIDDigestEncryptionAlgorithmSM2) {
			return nil, fmt.Errorf("SM2签名者版本或算法错误")
		}
	}
	var selected *auth2026Recipient
	for i := range body.Recipients {
		r := &body.Recipients[i]
		if r.Version != 1 || !r.Algorithm.Algorithm.Equal(pkcs7.OIDKeyEncryptionAlgorithmSM2) {
			return nil, fmt.Errorf("SM2接收者版本或算法错误")
		}
		if r.Identity.Serial != nil && r.Identity.Serial.Cmp(cert.SerialNumber) == 0 && bytes.Equal(r.Identity.Issuer.FullBytes, cert.RawIssuer) {
			if selected != nil {
				return nil, fmt.Errorf("接收者身份重复")
			}
			selected = r
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("没有匹配的接收者")
	}
	cek, e := sm2.Decrypt(key.WithObserver(req.observer), selected.Key)
	if e != nil {
		return nil, fmt.Errorf("内容密钥解密失败")
	}
	defer clear(cek)
	plain, authenticated, e := decryptContent2026(body.Content, cek)
	if e != nil {
		return nil, e
	}
	// Reconstitute the standard SignedData view without changing any signed
	// attribute/signature bytes, then call the original SM2 verifier.
	content, e := asn1.Marshal(plain)
	if e != nil {
		return nil, e
	}
	view := sm2SignedBody2026{Version: 1, Digests: body.Digests, Content: sm9Encap2026{Type: body.Content.Type, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: content}}, Certificates: body.Certificates, Revocations: body.Revocations, Signers: body.Signers}
	signed, e := wrapContentInfo2026(pkcs7.SM2OIDSignedData, view)
	if e != nil {
		return nil, e
	}
	p7, e := pkcs7.Parse(signed)
	if e != nil {
		return nil, e
	}
	if e = p7.WithObserver(req.observer).Verify(); e != nil {
		return nil, fmt.Errorf("SM2签名验证失败，未输出原文: %w", e)
	}
	return map[string]any{"plaintext": encoded(plain), "format": format, "version": 1, "signatureVerified": true, "signatureCount": len(body.Signers), "trustChecked": false, "protectedScope": "plaintext", "authenticated": authenticated, "structureChecked": true}, nil
}

func signedEnvelopeSM9Input2026(body sm9SignedEnvelope2026, plain []byte) ([]byte, error) {
	if body.Version == 1 {
		return plain, nil
	}
	if body.Version != 2 {
		return nil, fmt.Errorf("SM9签名信封版本仅支持1或2")
	}
	recipients, e := asn1.MarshalWithParams(body.Recipients, "set")
	if e != nil {
		return nil, e
	}
	content, e := asn1.Marshal(body.Content)
	if e != nil {
		return nil, e
	}
	return append(recipients, content...), nil
}
func verifySignedEnvelopeSM9_2026(body sm9SignedEnvelope2026, input []byte, req request) error {
	masterDER, e := decode(req.MasterPublic, "SM9签名主公钥")
	if e != nil {
		return e
	}
	master, e := observedUnmarshalSignMasterPublicKeyASN1(masterDER, req.observer)
	if e != nil {
		return e
	}
	content, e := asn1.Marshal(input)
	if e != nil {
		return e
	}
	view := sm9SignedBody2026{Version: 2, Digests: body.Digests, Content: sm9Encap2026{Type: sm9DataOID2026, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: content}}, Signers: body.Signers}
	der, e := wrapContentInfo2026(sm9SignedOID2026, view)
	if e != nil {
		return e
	}
	_, e = verifySM9Signed2026(der, nil, master)
	return e
}
func handleSM9SignedEnvelope2026(req request) (map[string]any, error) {
	format := containerFormat2026("SM9", "SignedAndEnvelopedData")
	oid := containerOID2026("SM9", 4)
	if req.Purpose == "signed-envelope-create" {
		version := req.ContainerVersion
		if version == 0 {
			version = 2
		}
		if version != 1 && version != 2 {
			return nil, fmt.Errorf("SM9签名信封版本仅支持1或2")
		}
		plain, e := containerInput2026(req)
		if e != nil {
			return nil, e
		}
		uid, e := decode(req.Identity, "签名者标识")
		if e != nil {
			return nil, e
		}
		recipientUID, e := decode(req.PeerIdentity, "接收者标识")
		if e != nil {
			return nil, e
		}
		masterDER, e := decode(req.MasterPublic, "SM9签名主公钥")
		if e != nil {
			return nil, e
		}
		master, e := observedUnmarshalSignMasterPublicKeyASN1(masterDER, req.observer)
		if e != nil {
			return nil, e
		}
		userDER, e := decode(req.UserPrivate, "SM9用户签名私钥")
		if e != nil {
			return nil, e
		}
		user, e := observedUnmarshalSignPrivateKeyASN1(userDER, req.observer)
		if e != nil {
			return nil, e
		}
		encDER, e := decode(req.EncryptionMasterPublic, "SM9加密主公钥")
		if e != nil {
			return nil, e
		}
		enc, e := observedUnmarshalEncryptMasterPublicKeyASN1(encDER, req.observer)
		if e != nil {
			return nil, e
		}
		now := time.Now()
		id, e := defaultSM9Identifier2026(uid, now)
		if e != nil {
			return nil, e
		}
		rid, e := defaultSM9Identifier2026(recipientUID, now)
		if e != nil {
			return nil, e
		}
		recipient, cek, e := sm9WrapRecipient2026(rid, enc)
		if e != nil {
			return nil, e
		}
		defer clear(cek)
		iv, e := containerIV2026(req)
		if e != nil {
			return nil, e
		}
		alg, ct, e := encryptContent2026(plain, cek, req.Context, iv)
		if e != nil {
			return nil, e
		}
		body := sm9SignedEnvelope2026{Version: version, Recipients: []sm9Recipient2026{recipient}, Content: sm9EncryptedContent2026{Type: sm9DataOID2026, Algorithm: alg, Encrypted: ct}}
		input, e := signedEnvelopeSM9Input2026(body, plain)
		if e != nil {
			return nil, e
		}
		signed, e := createSM9Signed2026(input, id, user, master, false, true)
		if e != nil {
			return nil, e
		}
		inner, e := openContentInfo2026(signed, sm9SignedOID2026)
		if e != nil {
			return nil, e
		}
		var sig sm9SignedBody2026
		if e = strictDER2026(inner, &sig, "SM9 SignedData"); e != nil {
			return nil, e
		}
		body.Digests, body.Signers = sig.Digests, sig.Signers
		der, e := wrapContentInfo2026(oid, body)
		if e != nil {
			return nil, e
		}
		protected := "plaintext"
		if version == 2 {
			protected = "recipientInfos-and-encryptedContentInfo"
		}
		observer.Emit(req.observer, observer.Step{Title: "SM9签名信封实际保护范围", Formula: "v1: SM3(M); v2: SM3(DER(recipientInfos)||DER(encryptedContentInfo))", Principle: "实际SignedAttributes中的messageDigest覆盖本版本规定的字节串；信任、标识吊销及参数发布者身份另行验证。", Values: []observer.Value{observer.Bytes("实际被签数据", input), observer.Text("本次版本", fmt.Sprint(version))}})
		return map[string]any{"ciphertext": encoded(der), "format": format, "version": version, "signatureVerified": true, "signatureCount": len(body.Signers), "trustChecked": false, "protectedScope": protected, "authenticated": !alg.Algorithm.Equal(sm4CBCOID2026), "structureChecked": true}, nil
	}
	der, e := decode(req.Ciphertext, "SM9签名及数字信封")
	if e != nil {
		return nil, e
	}
	inner, e := openContentInfo2026(der, oid)
	if e != nil {
		return nil, e
	}
	var body sm9SignedEnvelope2026
	if e = strictDER2026(inner, &body, "SM9 SignedAndEnvelopedData"); e != nil {
		return nil, e
	}
	if (body.Version != 1 && body.Version != 2) || len(body.Recipients) == 0 || len(body.Signers) == 0 || !body.Content.Type.Equal(sm9DataOID2026) {
		return nil, fmt.Errorf("SM9签名信封版本、接收者、签名者或内容类型错误")
	}
	// Version 2 authenticates recipients and ciphertext before decryption.
	if body.Version == 2 {
		input, e := signedEnvelopeSM9Input2026(body, nil)
		if e != nil {
			return nil, e
		}
		if e = verifySignedEnvelopeSM9_2026(body, input, req); e != nil {
			return nil, fmt.Errorf("SM9签名信封验证失败，未解密: %w", e)
		}
	}
	uid, e := decode(req.Identity, "接收者标识")
	if e != nil {
		return nil, e
	}
	privDER, e := decode(req.UserPrivate, "SM9用户解密私钥")
	if e != nil {
		return nil, e
	}
	user, e := observedUnmarshalEncryptPrivateKeyASN1(privDER, req.observer)
	if e != nil {
		return nil, e
	}
	cek, e := sm9UnwrapRecipient2026(body.Recipients, uid, user)
	if e != nil {
		return nil, e
	}
	defer clear(cek)
	plain, authenticated, e := decryptContent2026(auth2026Content{Type: body.Content.Type, Algorithm: body.Content.Algorithm, Encrypted: body.Content.Encrypted, Shared1: body.Content.Shared1, Shared2: body.Content.Shared2}, cek)
	if e != nil {
		return nil, e
	}
	if body.Version == 1 {
		if e = verifySignedEnvelopeSM9_2026(body, plain, req); e != nil {
			return nil, fmt.Errorf("SM9签名信封验证失败，未输出原文: %w", e)
		}
	}
	protected := "plaintext"
	if body.Version == 2 {
		protected = "recipientInfos-and-encryptedContentInfo"
	}
	return map[string]any{"plaintext": encoded(plain), "format": format, "version": body.Version, "signatureVerified": true, "signatureCount": len(body.Signers), "trustChecked": false, "protectedScope": protected, "authenticated": authenticated, "structureChecked": true}, nil
}
