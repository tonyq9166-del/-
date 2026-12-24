package main

// Offline GM/T 0024-2023 6.4.5.8 IBC recovery. The DTLS wrapper is
// handled by the capture parser. This does not invent the obsolete
// GB/T 38636-2020 IBCEncryptionKey[1024] representation.
import (
	"bytes"
	"encoding/asn1"
	"errors"

	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/smx509"
)

func handleDatagramSM9Premaster(req request) (map[string]any, error) {
	if req.ParameterSet != "SM9" || req.Purpose != "dtlcp-sm9-gmt0024" || req.Context != "0101" {
		return nil, errors.New("SM9预主密钥解封需要明确的GM/T0024—2023 IBC配置及ClientHello版本0101")
	}
	keyDER, err := datagramPremasterMaterial(req.PrivateKey, 128*1024)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	uid, err := datagramPremasterMaterial(req.Identity, 65535)
	if err != nil {
		return nil, err
	}
	masterDER, err := datagramPremasterMaterial(req.MasterPublic, 4096)
	if err != nil {
		return nil, err
	}
	ciphertext, err := datagramPremasterMaterial(req.Ciphertext, 16*1024)
	if err != nil {
		return nil, err
	}
	if cmsPDFCheckDER(keyDER, 0) != nil || cmsPDFCheckDER(masterDER, 0) != nil || cmsPDFCheckDER(ciphertext, 0) != nil {
		return nil, errors.New("SM9私钥、捕获主公钥和SM9Cipher必须是完整DER；不转换原始握手字节")
	}
	user, masterMatched, err := datagramSM9UserKey(keyDER, masterDER)
	if err != nil {
		return nil, err
	}
	if !user.ValidateUserKey(uid, 3) {
		return nil, errors.New("SM9用户私钥与捕获主公钥、标识及加密用途hid03的数学配对不符")
	}
	// The independently exercised GoTLCP IBC profile uses SM9Cipher
	// encType 0 (XOR). Do not silently guess SM4 modes or padding here.
	var c struct {
		EncType int
		C1      asn1.BitString
		C3      []byte
		C2      []byte
	}
	if rest, parseErr := asn1.Unmarshal(ciphertext, &c); parseErr != nil || len(rest) != 0 || c.EncType != 0 ||
		c.C1.BitLength != 65*8 || len(c.C1.Bytes) != 65 || c.C1.Bytes[0] != 4 || len(c.C3) != 32 || len(c.C2) != 48 {
		return nil, errors.New("此IBC解封配置需要SM9Cipher DER、encType=0、65字节点、32字节C3及48字节C2")
	}
	// No observer is attached: failed C3, version or later Finished must
	// never publish candidate PMS or intermediate secrets to learning UI.
	plain, err := sm9.DecryptASN1(user, uid, ciphertext)
	defer clear(plain)
	if err != nil || len(plain) != 48 || !bytes.Equal(plain[:2], []byte{1, 1}) {
		return nil, errors.New("SM9预主密钥解封失败；密钥、标识、C3、长度或ClientHello版本不匹配，未返回候选值")
	}
	return map[string]any{"output": encoded(plain), "algorithm": "SM9", "profile": "GM/T0024-2023-IBC-XOR", "masterPublicMatched": true, "embeddedMasterPublicMatched": masterMatched, "privateMasterMathematicallyChecked": true,
		"ciphertextAuthenticated": true, "trustChecked": false, "sessionAuthenticated": false}, nil
}

func datagramSM9UserKey(keyDER, masterDER []byte) (*sm9.EncryptPrivateKey, bool, error) {
	if cmsPDFCheckDER(keyDER, 0) != nil || cmsPDFCheckDER(masterDER, 0) != nil {
		return nil, false, errors.New("SM9私钥与捕获主公钥须为完整DER")
	}
	master, err := sm9.UnmarshalEncryptMasterPublicKeyASN1(masterDER)
	if err != nil {
		return nil, false, errors.New("捕获参数不是有效SM9加密主公钥")
	}
	var user *sm9.EncryptPrivateKey
	inner := keyDER
	if parsed, parseErr := smx509.ParsePKCS8PrivateKey(keyDER); parseErr == nil {
		var ok bool
		user, ok = parsed.(*sm9.EncryptPrivateKey)
		if !ok {
			return nil, false, errors.New("需要SM9用户加密私钥，不能使用签名密钥或主私钥")
		}
		var pkcs8 struct {
			Version    int
			Algorithm  asn1.RawValue
			PrivateKey []byte
		}
		if rest, parseErr := asn1.Unmarshal(keyDER, &pkcs8); parseErr != nil || len(rest) != 0 {
			return nil, false, errors.New("SM9 PKCS8私钥结构不完整")
		}
		inner = pkcs8.PrivateKey
	} else {
		user, err = sm9.UnmarshalEncryptPrivateKeyASN1(keyDER)
		if err != nil {
			return nil, false, errors.New("无法识别SM9用户加密私钥；需要未加密PKCS8或用户私钥ASN.1")
		}
	}
	// Bare user keys may omit their master public key. Do not call
	// MasterPublic() on that form (the upstream API assumes it exists),
	// nor label a caller-supplied master as a proven private/public match.
	masterMatched := false
	if len(inner) > 0 && inner[0] == 0x30 {
		var envelope struct {
			Private asn1.BitString
			Master  asn1.BitString `asn1:"optional"`
		}
		if rest, parseErr := asn1.Unmarshal(inner, &envelope); parseErr != nil || len(rest) != 0 {
			return nil, false, errors.New("SM9用户私钥及其可选主公钥结构无效")
		}
		if len(envelope.Master.Bytes) != 0 {
			embedded, parseErr := sm9.UnmarshalEncryptMasterPublicKeyRaw(envelope.Master.Bytes)
			if parseErr != nil || !bytes.Equal(embedded.Bytes(), master.Bytes()) {
				return nil, false, errors.New("SM9用户私钥自带主公钥与捕获IBC参数的加密主公钥不匹配")
			}
			masterMatched = true
		}
	}
	user.SetMasterPublic(master)
	return user, masterMatched, nil
}
