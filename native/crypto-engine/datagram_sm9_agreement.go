package main

// Recover the captured GM/T0024-2023 IBSDH exchange with the original
// local scalar, user key and both original ephemeral points. No fresh RNG.
import (
	"bytes"
	"errors"

	"github.com/emmansun/gmsm/sm9"
)

func handleDatagramSM9Agreement(req request) (map[string]any, error) {
	if req.ParameterSet != "SM9" || req.Purpose != "dtlcp-sm9-agreement-gmt0024" || req.Length != 48 || (req.Context != "server" && req.Context != "client") {
		return nil, errors.New("需要GM/T0024—2023 IBSDH、明确客户端/服务端角色及48字节预主密钥")
	}
	keyDER, err := datagramPremasterMaterial(req.PrivateKey, 128*1024)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	masterDER, err := datagramPremasterMaterial(req.MasterPublic, 4096)
	if err != nil {
		return nil, err
	}
	user, masterMatched, err := datagramSM9UserKey(keyDER, masterDER)
	if err != nil {
		return nil, err
	}
	uid, err := datagramPremasterMaterial(req.Identity, 65535)
	if err != nil {
		return nil, err
	}
	peerID, err := datagramPremasterMaterial(req.PeerIdentity, 65535)
	if err != nil {
		return nil, err
	}
	if !user.ValidateUserKey(uid, 2) {
		return nil, errors.New("SM9用户私钥与捕获主公钥、本方标识及协商用途hid02的数学配对不符")
	}
	r, err := datagramPremasterMaterial(req.Key, 32)
	if err != nil || len(r) != 32 {
		return nil, errors.New("IBSDH需要本次捕获会话原始32字节临时私有标量，不能使用新随机数")
	}
	defer clear(r)
	readPoint := func(value string) ([]byte, error) {
		point, e := datagramPremasterMaterial(value, 65)
		if e != nil || len(point) != 65 || point[0] != 4 {
			return nil, errors.New("IBSDH临时公钥须为65字节未压缩SM9 G1点")
		}
		if _, e = sm9.UnmarshalEncryptMasterPublicKeyRaw(point); e != nil {
			return nil, errors.New("IBSDH临时点不在SM9 G1曲线上")
		}
		return point, nil
	}
	own, err := readPoint(req.Input)
	if err != nil {
		return nil, err
	}
	peer, err := readPoint(req.PublicKey)
	if err != nil {
		return nil, err
	}
	exchange := user.NewKeyExchange(uid, peerID, 48, false)
	defer exchange.Destroy()
	// gmsm randomScalar reads exactly 32 bytes and rejects 0 or >=N.
	// A finite reader cannot fall back to fresh randomness on rejection.
	reader := bytes.NewReader(r)
	var actual, shared []byte
	if req.Context == "server" {
		actual, err = exchange.InitKeyExchange(reader, 2)
		if err == nil && bytes.Equal(actual, own) {
			shared, _, err = exchange.ConfirmResponder(peer, nil)
		}
	} else {
		actual, _, err = exchange.RespondKeyExchange(reader, 2, peer)
		if err == nil && bytes.Equal(actual, own) {
			shared, err = exchange.ConfirmInitiator(nil)
		}
	}
	defer clear(shared)
	if err != nil || reader.Len() != 0 || !bytes.Equal(actual, own) || len(shared) != 48 {
		return nil, errors.New("IBSDH协商失败；临时私钥/本方公钥、角色、标识、主公钥或对方点不匹配，未返回候选预主密钥")
	}
	// No key-confirmation claim: the UI must check BOTH captured Finished
	// messages before publishing PMS, decrypted application or learning.
	return map[string]any{"output": encoded(shared), "algorithm": "SM9", "profile": "GM/T0024-2023-IBSDH", "ephemeralMatched": true, "masterPublicMatched": true, "embeddedMasterPublicMatched": masterMatched, "privateMasterMathematicallyChecked": true, "trustChecked": false, "sessionAuthenticated": false}, nil
}
