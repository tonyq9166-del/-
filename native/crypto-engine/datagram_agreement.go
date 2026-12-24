package main

// Offline recovery of the ONE captured SM2 exchange. No fresh random values,
// no ordinary ECDH substitute, and no identity/trust claim before Finished.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"

	"github.com/emmansun/gmsm/ecdh"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func handleDatagramAgreement(req request) (map[string]any, error) {
	if req.ParameterSet == "SM9" || req.Purpose == "dtlcp-sm9-agreement-gmt0024" {
		return handleDatagramSM9Agreement(req)
	}
	if req.ParameterSet != "SM2" || req.Purpose != "dtlcp-agreement" || req.Length != 48 || (req.Context != "client" && req.Context != "server") {
		return nil, errors.New("需要明确DTLCP SM2协商、客户端/服务端角色及48字节预主密钥")
	}
	read := func(s string, n int) ([]byte, error) { return datagramPremasterMaterial(s, n) }
	keyDER, err := read(req.PrivateKey, 128*1024)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	key, err := parsePrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	longTerm, ok := key.(*sm2.PrivateKey)
	if !ok {
		return nil, errors.New("协商长期私钥必须为SM2私钥，不能替换曲线")
	}
	certKey := func(s string) (*ecdsa.PublicKey, error) {
		der, e := read(s, 128*1024)
		if e != nil {
			return nil, e
		}
		cert, e := smx509.ParseCertificate(der)
		if e != nil || (!capturedCertificateAllows(cert, x509.KeyUsageKeyAgreement)) {
			return nil, errors.New("捕获加密证书格式或密钥协商用途不符")
		}
		pub, valid := cert.PublicKey.(*ecdsa.PublicKey)
		if !valid || pub.Curve != sm2.P256() {
			return nil, errors.New("捕获双方加密证书必须使用SM2曲线")
		}
		return pub, nil
	}
	own, err := certKey(req.Certificate)
	if err != nil {
		return nil, err
	}
	peer, err := certKey(req.PeerCertificate)
	if err != nil {
		return nil, err
	}
	if !longTerm.PublicKey.Equal(own) {
		return nil, errors.New("长期私钥与本方实际捕获加密证书不匹配")
	}
	raw, err := read(req.Key, 32)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) != 32 {
		return nil, errors.New("SM2本轮临时标量必须为32字节，不能截断或取模")
	}
	ephemeral, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("SM2本轮临时标量超出有效范围")
	}
	ownPoint, err := read(req.Input, 65)
	if err != nil {
		return nil, err
	}
	if len(ownPoint) != 65 || !bytes.Equal(ephemeral.PublicKey().Bytes(), ownPoint) {
		return nil, errors.New("临时私钥与本轮捕获的本方临时公钥不匹配")
	}
	peerPoint, err := read(req.PublicKey, 65)
	if err != nil {
		return nil, err
	}
	if len(peerPoint) != 65 {
		return nil, errors.New("对方临时公钥必须为完整65字节未压缩SM2点")
	}
	peerEphemeral, err := ecdh.P256().NewPublicKey(peerPoint)
	if err != nil {
		return nil, errors.New("对方临时SM2点无效或不在曲线上")
	}
	localStatic, err := longTerm.ECDH()
	if err != nil {
		return nil, err
	}
	remoteStatic, err := ecdh.P256().NewPublicKey(elliptic.Marshal(peer.Curve, peer.X, peer.Y))
	if err != nil {
		return nil, err
	}
	identity := func(s string) ([]byte, error) {
		if s == "" {
			return []byte("1234567812345678"), nil
		}
		return read(s, 8191)
	}
	id, err := identity(req.Identity)
	if err != nil {
		return nil, err
	}
	peerID, err := identity(req.PeerIdentity)
	if err != nil {
		return nil, err
	}
	uv, err := localStatic.SM2MQV(ephemeral, remoteStatic, peerEphemeral)
	if err != nil {
		return nil, errors.New("SM2协商共享点无效，未返回候选预主密钥")
	}
	// GB/T38636: server initiates A, client responds B. ZA is server.
	pms, err := uv.SM2SharedKey(req.Context == "client", 48, localStatic.PublicKey(), remoteStatic, id, peerID)
	if err != nil {
		return nil, err
	}
	defer clear(pms)
	if len(pms) != 48 || bytes.Equal(pms, make([]byte, 48)) {
		return nil, errors.New("SM2协商KDF结果无效")
	}
	// Deliberately do not emit req.observer: the caller buffers this real result
	// until BOTH Finished authenticate the captured transcript.
	return map[string]any{"output": encoded(pms), "algorithm": "SM2", "keyExchange": "SM2-MQV-SM3", "certificateMatched": true, "ephemeralMatched": true, "trustChecked": false, "sessionAuthenticated": false}, nil
}
