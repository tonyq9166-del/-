package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/smx509"
	"github.com/emmansun/gmsm/zuc"
)

type request struct {
	LearningTrace          bool `json:"learningTrace,omitempty"`
	observer               observer.Observer
	Command                string `json:"command"`
	VerificationTime       string `json:"verificationTime,omitempty"`
	ParameterSet           string `json:"parameterSet,omitempty"`
	Context                string `json:"context,omitempty"`
	ContainerVersion       int    `json:"containerVersion,omitempty"`
	RecipientCertificate   string `json:"recipientCertificate,omitempty"`
	PeerCertificate        string `json:"peerCertificate,omitempty"`
	EncryptionMasterPublic string `json:"encryptionMasterPublic,omitempty"`
	PublicKey              string `json:"publicKey,omitempty"`
	Purpose                string `json:"purpose,omitempty"`
	Key                    string `json:"key,omitempty"`
	HashKey                string `json:"hashKey,omitempty"`
	TagKey                 string `json:"tagKey,omitempty"`
	AAD                    string `json:"aad,omitempty"`
	IV                     string `json:"iv,omitempty"`
	Input                  string `json:"input,omitempty"`
	Identity               string `json:"identity,omitempty"`
	MasterPrivate          string `json:"masterPrivate,omitempty"`
	MasterPublic           string `json:"masterPublic,omitempty"`
	UserPrivate            string `json:"userPrivate,omitempty"`
	PeerUserPrivate        string `json:"peerUserPrivate,omitempty"`
	PeerIdentity           string `json:"peerIdentity,omitempty"`
	Certificate            string `json:"certificate,omitempty"`
	IssuerCertificate      string `json:"issuerCertificate,omitempty"`
	PrivateKey             string `json:"privateKey,omitempty"`
	Detached               bool   `json:"detached,omitempty"`
	MessageConfirmed       bool   `json:"messageConfirmed,omitempty"`
	Signature              string `json:"signature,omitempty"`
	Ciphertext             string `json:"ciphertext,omitempty"`
	Capsule                string `json:"capsule,omitempty"`
	Length                 int    `json:"length,omitempty"`
	TagSize                int    `json:"tagSize,omitempty"`
	inputPresent           bool
}

type response struct {
	OK    bool           `json:"ok"`
	Error string         `json:"error,omitempty"`
	Data  map[string]any `json:"data,omitempty"`
}

func decode(value, label string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s不能为空", label)
	}
	bytes, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s不是有效 Base64：%w", label, err)
	}
	if len(bytes) == 0 {
		return nil, fmt.Errorf("%s解码后不能为空", label)
	}
	return bytes, nil
}

func encoded(value []byte) string {
	return base64.StdEncoding.EncodeToString(value)
}

type sm9UserPrivateEnvelope struct {
	Private      asn1.BitString
	MasterPublic asn1.BitString
}

func marshalSM9UserPrivate(privateBytes, masterPublicBytes []byte) ([]byte, error) {
	return asn1.Marshal(sm9UserPrivateEnvelope{
		Private:      asn1.BitString{Bytes: privateBytes, BitLength: len(privateBytes) * 8},
		MasterPublic: asn1.BitString{Bytes: masterPublicBytes, BitLength: len(masterPublicBytes) * 8},
	})
}

func parsePrivateKey(der []byte) (crypto.PrivateKey, error) {
	if key, err := smx509.ParsePKCS8PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := smx509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := smx509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("无法识别私钥：仅支持 PKCS#8、PKCS#1 和 SEC1 DER")
}

func purpose(value string) string {
	if value == "sign" {
		return "sign"
	}
	if value == "agreement" {
		return "agreement"
	}
	return "encrypt"
}

func sm9HID(value string) byte {
	switch purpose(value) {
	case "sign":
		return 0x01
	case "agreement":
		return 0x02
	default:
		return 0x03
	}
}

func handleObserved(req request) (map[string]any, error) {
	if err := validateRequestPurpose(req); err != nil {
		return nil, err
	}
	switch req.Command {
	case "pqcGenerate", "pqcSign", "pqcVerify":
		return handlePQCSignature(req)
	case "standardContainer2026":
		return handleStandardContainer2026(req)
	case "timestampVerify2025":
		return handleTimestamp2025(req)
	case "cmsEnvelopedDecrypt":
		return handleCMSEnvelopedPDF(req)
	case "datagramAgreement":
		return handleDatagramAgreement(req)
	case "datagramPremasterDecrypt":
		return handleDatagramPremaster(req)
	case "selfTest":
		return runSelfTest()
	case "engineCapabilities":
		return engineCapabilities(), nil
	case "ocspVerify":
		return handleOCSPVerify(req)
	case "pqcInspect":
		return handlePQCInspect(req)
	case "sm2CollaborativeDemo":
		return handleCollaborativeDemo(req)
	case "mlkemGenerate", "mlkemEncapsulate", "mlkemDecapsulate":
		return handleMLKEM(req)
	case "zucAuthSeal", "zucAuthOpen":
		return handleZUCAuthenticated(req)
	case "zucCrypt":
		key, err := decode(req.Key, "ZUC 密钥")
		if err != nil {
			return nil, err
		}
		iv, err := decode(req.IV, "ZUC IV")
		if err != nil {
			return nil, err
		}
		input, err := messageBytes(req, "ZUC 输入")
		if err != nil {
			return nil, err
		}
		stream, err := zuc.NewCipherWithObserver(key, iv, req.observer)
		if err != nil {
			return nil, err
		}
		output := make([]byte, len(input))
		stream.XORKeyStream(output, input)
		return map[string]any{"output": encoded(output)}, nil
	case "zucMac":
		key, err := decode(req.Key, "ZUC 密钥")
		if err != nil {
			return nil, err
		}
		iv, err := decode(req.IV, "ZUC IV")
		if err != nil {
			return nil, err
		}
		input, err := messageBytes(req, "ZUC 输入")
		if err != nil {
			return nil, err
		}
		var tag []byte
		if len(key) == 16 {
			h, err := zuc.NewHashWithObserver(key, iv, req.observer)
			if err != nil {
				return nil, err
			}
			_, _ = h.Write(input)
			tag = h.Sum(nil)
		} else {
			tagSize := req.TagSize
			if tagSize == 0 {
				tagSize = 16
			}
			h, err := zuc.NewHash256WithObserver(key, iv, tagSize, req.observer)
			if err != nil {
				return nil, err
			}
			_, _ = h.Write(input)
			tag = h.Sum(nil)
		}
		return map[string]any{"output": encoded(tag)}, nil
	case "sm9GenerateMaster":
		if purpose(req.Purpose) == "sign" {
			privateKey, err := sm9.GenerateSignMasterKeyWithObserver(rand.Reader, req.observer)
			if err != nil {
				return nil, err
			}
			privateDer, err := privateKey.MarshalASN1()
			if err != nil {
				return nil, err
			}
			publicDer, err := privateKey.PublicKey().MarshalASN1()
			if err != nil {
				return nil, err
			}
			return map[string]any{"privateKey": encoded(privateDer), "publicKey": encoded(publicDer)}, nil
		}
		privateKey, err := sm9.GenerateEncryptMasterKeyWithObserver(rand.Reader, req.observer)
		if err != nil {
			return nil, err
		}
		privateDer, err := privateKey.MarshalASN1()
		if err != nil {
			return nil, err
		}
		publicDer, err := privateKey.PublicKey().MarshalASN1()
		if err != nil {
			return nil, err
		}
		return map[string]any{"privateKey": encoded(privateDer), "publicKey": encoded(publicDer)}, nil
	case "sm9GenerateUser":
		masterDer, err := decode(req.MasterPrivate, "SM9 主私钥")
		if err != nil {
			return nil, err
		}
		uid, err := decode(req.Identity, "SM9 用户标识")
		if err != nil {
			return nil, err
		}
		if purpose(req.Purpose) == "sign" {
			master, err := observedUnmarshalSignMasterPrivateKeyASN1(masterDer, req.observer)
			if err != nil {
				return nil, err
			}
			user, err := master.GenerateUserKey(uid, 0x01)
			if err != nil {
				return nil, err
			}
			userDer, err := marshalSM9UserPrivate(user.Bytes(), user.MasterPublic().Bytes())
			if err != nil {
				return nil, err
			}
			return map[string]any{"userPrivate": encoded(userDer)}, nil
		}
		master, err := observedUnmarshalEncryptMasterPrivateKeyASN1(masterDer, req.observer)
		if err != nil {
			return nil, err
		}
		user, err := master.GenerateUserKey(uid, sm9HID(req.Purpose))
		if err != nil {
			return nil, err
		}
		userDer, err := marshalSM9UserPrivate(user.Bytes(), user.MasterPublic().Bytes())
		if err != nil {
			return nil, err
		}
		return map[string]any{"userPrivate": encoded(userDer)}, nil
	case "sm9Sign":
		if req.ParameterSet == "sm9-signed-2026" {
			userDER, err := decode(req.UserPrivate, "SM9用户签名私钥")
			if err != nil {
				return nil, err
			}
			user, err := observedUnmarshalSignPrivateKeyASN1(userDER, req.observer)
			if err != nil {
				return nil, err
			}
			masterDER, err := decode(req.MasterPublic, "SM9签名主公钥")
			if err != nil {
				return nil, err
			}
			master, err := observedUnmarshalSignMasterPublicKeyASN1(masterDER, req.observer)
			if err != nil {
				return nil, err
			}
			uid, err := decode(req.Identity, "SM9用户标识")
			if err != nil {
				return nil, err
			}
			identifier, err := defaultSM9Identifier2026(uid, time.Now())
			if err != nil {
				return nil, err
			}
			content, err := messageBytes(req, "SM9 签名消息")
			if err != nil {
				return nil, err
			}
			signature, err := createSM9Signed2026(content, identifier, user, master, req.Detached, true)
			if err != nil {
				return nil, err
			}
			return map[string]any{"signature": encoded(signature), "format": "SM9 SignedData", "detached": req.Detached}, nil
		}
		if req.ParameterSet != "" {
			return nil, errors.New("不支持的SM9签名格式")
		}
		userDer, err := decode(req.UserPrivate, "SM9 用户签名私钥")
		if err != nil {
			return nil, err
		}
		message, err := messageBytes(req, "SM9 签名消息")
		if err != nil {
			return nil, err
		}
		user, err := observedUnmarshalSignPrivateKeyASN1(userDer, req.observer)
		if err != nil {
			return nil, err
		}
		signature, err := sm9.SignASN1(rand.Reader, user, message)
		if err != nil {
			return nil, err
		}
		return map[string]any{"signature": encoded(signature)}, nil
	case "sm9Verify":
		if req.ParameterSet == "sm9-signed-2026" {
			masterDER, err := decode(req.MasterPublic, "SM9签名主公钥")
			if err != nil {
				return nil, err
			}
			master, err := observedUnmarshalSignMasterPublicKeyASN1(masterDER, req.observer)
			if err != nil {
				return nil, err
			}
			signature, err := decode(req.Signature, "SM9签名容器")
			if err != nil {
				return nil, err
			}
			var content []byte
			if req.MessageConfirmed || req.inputPresent || req.Input != "" {
				content, err = messageBytes(req, "SM9 验签消息")
				if err != nil {
					return nil, err
				}
			}
			count, err := verifySM9Signed2026(signature, content, master)
			if err != nil {
				return nil, err
			}
			return map[string]any{"verified": true, "signerCount": count, "format": "SM9 SignedData"}, nil
		}
		if req.ParameterSet != "" {
			return nil, errors.New("不支持的SM9签名格式")
		}
		publicDer, err := decode(req.MasterPublic, "SM9 签名主公钥")
		if err != nil {
			return nil, err
		}
		uid, err := decode(req.Identity, "SM9 用户标识")
		if err != nil {
			return nil, err
		}
		message, err := messageBytes(req, "SM9 验签消息")
		if err != nil {
			return nil, err
		}
		signature, err := decode(req.Signature, "SM9 签名")
		if err != nil {
			return nil, err
		}
		publicKey, err := observedUnmarshalSignMasterPublicKeyASN1(publicDer, req.observer)
		if err != nil {
			return nil, err
		}
		adapted, err := normalizeSM9VerificationSignature(signature)
		if err != nil {
			return nil, err
		}
		result := map[string]any{
			"verified":        adapted.Valid && sm9.VerifyASN1(publicKey, uid, 0x01, message, adapted.DER),
			"signatureFormat": adapted.Format,
			"signatureBytes":  len(signature),
		}
		// A normalized raw signature is always a small DER envelope. Preserve
		// arbitrary legacy DER input without duplicating it in a response.
		if adapted.Format != "asn1-der" {
			result["normalizedSignature"] = encoded(adapted.DER)
		}
		if adapted.Detail != "" {
			result["detail"] = adapted.Detail
		}
		return result, nil
	case "sm9Encrypt":
		if req.ParameterSet != "" {
			return handleSM9Envelope2026(req)
		}
		publicDer, err := decode(req.MasterPublic, "SM9 加密主公钥")
		if err != nil {
			return nil, err
		}
		uid, err := decode(req.Identity, "SM9 用户标识")
		if err != nil {
			return nil, err
		}
		plaintext, err := decode(req.Input, "SM9 明文")
		if err != nil {
			return nil, err
		}
		publicKey, err := observedUnmarshalEncryptMasterPublicKeyASN1(publicDer, req.observer)
		if err != nil {
			return nil, err
		}
		ciphertext, err := sm9.EncryptASN1(rand.Reader, publicKey, uid, 0x03, plaintext, sm9.DefaultEncrypterOpts)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ciphertext": encoded(ciphertext)}, nil
	case "sm9Decrypt":
		if req.ParameterSet != "" {
			return handleSM9Envelope2026(req)
		}
		userDer, err := decode(req.UserPrivate, "SM9 用户加密私钥")
		if err != nil {
			return nil, err
		}
		uid, err := decode(req.Identity, "SM9 用户标识")
		if err != nil {
			return nil, err
		}
		ciphertext, err := decode(req.Ciphertext, "SM9 密文")
		if err != nil {
			return nil, err
		}
		user, err := observedUnmarshalEncryptPrivateKeyASN1(userDer, req.observer)
		if err != nil {
			return nil, err
		}
		plaintext, err := sm9.DecryptASN1(user, uid, ciphertext)
		if err != nil {
			return nil, err
		}
		return map[string]any{"plaintext": encoded(plaintext)}, nil
	case "sm9Wrap":
		publicDer, err := decode(req.MasterPublic, "SM9 加密主公钥")
		if err != nil {
			return nil, err
		}
		uid, err := decode(req.Identity, "SM9 用户标识")
		if err != nil {
			return nil, err
		}
		if req.Length <= 0 || req.Length > 4096 {
			return nil, errors.New("SM9 封装密钥长度必须为 1-4096 字节")
		}
		publicKey, err := observedUnmarshalEncryptMasterPublicKeyASN1(publicDer, req.observer)
		if err != nil {
			return nil, err
		}
		key, capsule, err := sm9.WrapKey(rand.Reader, publicKey, uid, 0x03, req.Length)
		if err != nil {
			return nil, err
		}
		return map[string]any{"key": encoded(key), "capsule": encoded(capsule)}, nil
	case "sm9Unwrap":
		userDer, err := decode(req.UserPrivate, "SM9 用户加密私钥")
		if err != nil {
			return nil, err
		}
		uid, err := decode(req.Identity, "SM9 用户标识")
		if err != nil {
			return nil, err
		}
		capsule, err := decode(req.Capsule, "SM9 封装密文")
		if err != nil {
			return nil, err
		}
		if req.Length <= 0 || req.Length > 4096 {
			return nil, errors.New("SM9 解封装密钥长度必须为 1-4096 字节")
		}
		user, err := observedUnmarshalEncryptPrivateKeyASN1(userDer, req.observer)
		if err != nil {
			return nil, err
		}
		key, err := sm9.UnwrapKey(user, uid, capsule, req.Length)
		if err != nil {
			return nil, err
		}
		return map[string]any{"key": encoded(key)}, nil
	case "sm9Agreement":
		initiatorDer, err := decode(req.UserPrivate, "SM9 发起方协商私钥")
		if err != nil {
			return nil, err
		}
		responderDer, err := decode(req.PeerUserPrivate, "SM9 响应方协商私钥")
		if err != nil {
			return nil, err
		}
		initiatorID, err := decode(req.Identity, "SM9 发起方标识")
		if err != nil {
			return nil, err
		}
		responderID, err := decode(req.PeerIdentity, "SM9 响应方标识")
		if err != nil {
			return nil, err
		}
		if req.Length <= 0 || req.Length > 4096 {
			return nil, errors.New("SM9 协商密钥长度必须为 1-4096 字节")
		}
		initiatorKey, err := observedUnmarshalEncryptPrivateKeyASN1(initiatorDer, req.observer)
		if err != nil {
			return nil, err
		}
		responderKey, err := observedUnmarshalEncryptPrivateKeyASN1(responderDer, req.observer)
		if err != nil {
			return nil, err
		}
		initiator := initiatorKey.NewKeyExchange(initiatorID, responderID, req.Length, true)
		responder := responderKey.NewKeyExchange(responderID, initiatorID, req.Length, true)
		defer initiator.Destroy()
		defer responder.Destroy()
		rA, err := initiator.InitKeyExchange(rand.Reader, 0x02)
		if err != nil {
			return nil, err
		}
		rB, sigB, err := responder.RespondKeyExchange(rand.Reader, 0x02, rA)
		if err != nil {
			return nil, err
		}
		initiatorSecret, sigA, err := initiator.ConfirmResponder(rB, sigB)
		if err != nil {
			return nil, err
		}
		responderSecret, err := responder.ConfirmInitiator(sigA)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(initiatorSecret, responderSecret) {
			return nil, errors.New("SM9 双方协商密钥不一致")
		}
		return map[string]any{"key": encoded(initiatorSecret), "confirmed": true}, nil
	case "sm2Agreement":
		initiatorBytes, err := decode(req.UserPrivate, "SM2 发起方私钥")
		if err != nil {
			return nil, err
		}
		responderBytes, err := decode(req.PeerUserPrivate, "SM2 响应方私钥")
		if err != nil {
			return nil, err
		}
		initiatorID, err := decode(req.Identity, "SM2 发起方标识")
		if err != nil {
			return nil, err
		}
		responderID, err := decode(req.PeerIdentity, "SM2 响应方标识")
		if err != nil {
			return nil, err
		}
		if req.Length <= 0 || req.Length > 4096 {
			return nil, errors.New("SM2 协商密钥长度必须为 1-4096 字节")
		}
		initiatorKey, err := sm2.NewPrivateKey(initiatorBytes)
		if err != nil {
			return nil, err
		}
		responderKey, err := sm2.NewPrivateKey(responderBytes)
		if err != nil {
			return nil, err
		}
		initiatorKey = initiatorKey.WithObserver(req.observer)
		responderKey = responderKey.WithObserver(req.observer)
		initiator, err := sm2.NewKeyExchange(initiatorKey, &responderKey.PublicKey, initiatorID, responderID, req.Length, true)
		if err != nil {
			return nil, err
		}
		responder, err := sm2.NewKeyExchange(responderKey, &initiatorKey.PublicKey, responderID, initiatorID, req.Length, true)
		if err != nil {
			return nil, err
		}
		defer initiator.Destroy()
		defer responder.Destroy()
		rA, err := initiator.InitKeyExchange(rand.Reader)
		if err != nil {
			return nil, err
		}
		rB, sigB, err := responder.RepondKeyExchange(rand.Reader, rA)
		if err != nil {
			return nil, err
		}
		initiatorSecret, sigA, err := initiator.ConfirmResponder(rB, sigB)
		if err != nil {
			return nil, err
		}
		responderSecret, err := responder.ConfirmInitiator(sigA)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(initiatorSecret, responderSecret) {
			return nil, errors.New("SM2 双方协商密钥不一致")
		}
		return observedSM2AgreementResult(req.observer, rA, rB, sigA, sigB, initiatorSecret, responderSecret), nil
	case "sm2AuthSeal", "sm2AuthOpen":
		certificateDER, err := decode(req.Certificate, "接收者证书")
		if err != nil {
			return nil, err
		}
		certificate, err := smx509.ParseCertificate(certificateDER)
		if err != nil {
			return nil, err
		}
		if req.Command == "sm2AuthSeal" {
			content, err := base64.StdEncoding.DecodeString(req.Input)
			if err != nil {
				return nil, err
			}
			sealed, err := sealSM2Auth2026Observed(content, certificate, req.ParameterSet, true, req.observer)
			if err != nil {
				return nil, err
			}
			return map[string]any{"ciphertext": encoded(sealed)}, nil
		}
		privateDER, err := decode(req.PrivateKey, "接收者私钥")
		if err != nil {
			return nil, err
		}
		private, err := parsePrivateKey(privateDER)
		if err != nil {
			return nil, err
		}
		key, ok := private.(*sm2.PrivateKey)
		if !ok {
			return nil, errors.New("鉴别信封需要SM2私钥")
		}
		sealed, err := decode(req.Ciphertext, "鉴别信封")
		if err != nil {
			return nil, err
		}
		content, err := openSM2Auth2026Observed(sealed, certificate, key, req.observer)
		if err != nil {
			return nil, err
		}
		return map[string]any{"content": encoded(content), "authenticated": true}, nil
	case "pkcs7Sign":
		if req.ParameterSet != "" && req.ParameterSet != "sm2-2026" {
			return nil, errors.New("不支持的签名封装格式")
		}
		content, err := messageBytes(req, "签名原文")
		if err != nil {
			return nil, err
		}
		certificateDER, err := decode(req.Certificate, "签名证书")
		if err != nil {
			return nil, err
		}
		privateDER, err := decode(req.PrivateKey, "签名私钥")
		if err != nil {
			return nil, err
		}
		certificate, err := smx509.ParseCertificate(certificateDER)
		if err != nil {
			return nil, err
		}
		privateKey, err := parsePrivateKey(privateDER)
		if err != nil {
			return nil, err
		}
		digest, err := cmsSigningDigest(certificate, privateKey)
		if err != nil {
			return nil, err
		}
		if req.ParameterSet == "sm2-2026" {
			signature, err := sm2Signed2026Observed(content, certificate, privateKey, req.Detached, req.observer)
			if err != nil {
				return nil, err
			}
			return map[string]any{"signature": encoded(signature), "format": "GB/T 35275-2026 SignedData"}, nil
		}
		signedData, err := pkcs7.NewSignedData(content)
		if err != nil {
			return nil, err
		}
		signedData.SetDigestAlgorithm(digest)
		signedData.WithObserver(req.observer)
		if err = signedData.AddSigner(certificate, privateKey, pkcs7.SignerInfoConfig{}); err != nil {
			return nil, err
		}
		// gmsm adds NULL parameters to every CMS signature algorithm. PQC
		// profiles require absent parameters; adjust only this unsigned field
		// before encoding, leaving signed attributes and signature bytes intact.
		for i := range signedData.GetSignedData().SignerInfos {
			algorithm := &signedData.GetSignedData().SignerInfos[i].DigestEncryptionAlgorithm
			if pqcAlgorithm(algorithm.Algorithm).SignatureBytes > 0 {
				algorithm.Parameters = asn1.RawValue{}
			}
		}
		if req.Detached {
			signedData.Detach()
		}
		signature, err := signedData.Finish()
		if err != nil {
			return nil, err
		}
		// Verify the generated container before exposing it as a successful result.
		check, err := pkcs7.Parse(signature)
		if err != nil {
			return nil, fmt.Errorf("生成的 CMS 容器解析失败：%w", err)
		}
		if req.Detached {
			check.Content = content
		}
		if err = validatePQCCMSSigners(check); err != nil {
			return nil, fmt.Errorf("生成的 CMS 算法参数验证失败：%w", err)
		}
		if err = check.WithObserver(req.observer).Verify(); err != nil {
			return nil, fmt.Errorf("生成的 CMS 签名验证失败：%w", err)
		}
		return map[string]any{"signature": encoded(signature)}, nil
	case "pkcs7Verify":
		signature, err := decode(req.Signature, "PKCS#7 签名")
		if err != nil {
			return nil, err
		}
		return verifyPKCS7Detailed(req, signature)
	default:
		return nil, fmt.Errorf("未知密码引擎命令：%s", req.Command)
	}
}

func runSelfTest() (map[string]any, error) {
	if err := selfTestNativeObservers(); err != nil {
		return nil, err
	}
	key := []byte("change this pass")
	iv := []byte("change this pass")
	h, err := zuc.NewHash(key, iv)
	if err != nil {
		return nil, err
	}
	_, _ = h.Write([]byte("hello world\n"))
	if fmt.Sprintf("%x", h.Sum(nil)) != "c43cd26a" {
		return nil, errors.New("ZUC-128 完整性算法已知向量自检失败")
	}
	master, err := sm9.GenerateSignMasterKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	uid := []byte("self-test@example")
	user, err := master.GenerateUserKey(uid, 0x01)
	if err != nil {
		return nil, err
	}
	message := []byte("SM9 self test")
	signature, err := sm9.SignASN1(rand.Reader, user, message)
	if err != nil {
		return nil, err
	}
	if !sm9.VerifyASN1(master.PublicKey(), uid, 0x01, message, signature) {
		return nil, errors.New("SM9 签名验签自检失败")
	}
	authenticated, err := selfTestZUCAuthenticated()
	if err != nil {
		return nil, err
	}
	return map[string]any{"engine": "gmsm", "version": "v0.43.0", "sourceExtensions": "controlled-request-local-observers-20261024", "observedMLKEM": true, "zuc": true, "sm9": true, "zucAuthenticated": authenticated}, nil
}

func main() {
	req, err := readNativeRequest(os.Stdin)
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(response{OK: false, Error: err.Error()})
		return
	}
	data, err := handle(req)
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(response{OK: false, Error: err.Error()})
		return
	}
	_ = json.NewEncoder(os.Stdout).Encode(response{OK: true, Data: data})
}
