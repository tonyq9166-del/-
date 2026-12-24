package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/smx509"
)

type cmsPDFKeyAgree struct {
	originator []byte
	curveOID   asn1.ObjectIdentifier
	ukm        []byte
	ukmPresent bool
	algorithm  pkix.AlgorithmIdentifier
	wrap       pkix.AlgorithmIdentifier
	hash       crypto.Hash
	kekBytes   int
	keys       []cmsPDFKeyAgreeKey
}
type cmsPDFKeyAgreeKey struct {
	identifier asn1.RawValue
	encrypted  []byte
}
type cmsPDFSharedInfo struct {
	KeyInfo     pkix.AlgorithmIdentifier
	EntityUInfo asn1.RawValue `asn1:"optional"`
	SuppPubInfo asn1.RawValue
}
type cmsPDFECKey struct {
	Version       int
	PrivateKey    []byte
	NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey     asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

func cmsPDFECPrivateKey(der []byte) (*ecdh.PrivateKey, error) {
	inner := der
	var p8 cmsPDFPKCS8
	if err := strictDER2026(der, &p8, "EC PKCS#8"); err == nil {
		if p8.Version != 0 || p8.Algorithm.Algorithm.String() != "1.2.840.10045.2.1" {
			return nil, fmt.Errorf("EC PKCS#8版本或算法错误")
		}
		var named asn1.ObjectIdentifier
		if err := strictDER2026(p8.Algorithm.Parameters.FullBytes, &named, "EC命名曲线"); err != nil {
			return nil, err
		}
		switch named.String() {
		case "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35":
		default:
			return nil, fmt.Errorf("EC PKCS#8命名曲线不支持")
		}
		inner = p8.PrivateKey
	}
	var sec1 cmsPDFECKey
	if err := cmsPDFCheckDER(inner, 0); err != nil {
		return nil, err
	}
	if err := strictDER2026(inner, &sec1, "EC SEC1私钥"); err != nil || sec1.Version != 1 {
		return nil, fmt.Errorf("EC SEC1版本或字段错误")
	}
	var parsed any
	var err error
	if parsed, err = x509.ParsePKCS8PrivateKey(der); err != nil {
		parsed, err = x509.ParseECPrivateKey(der)
	}
	if err != nil {
		return nil, fmt.Errorf("ECDH私钥须为未加密PKCS#8或SEC1 EC私钥")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("收件人须为P-256/P-384/P-521 EC私钥")
	}
	switch key.Curve {
	case elliptic.P256(), elliptic.P384(), elliptic.P521():
	default:
		return nil, fmt.Errorf("ECDH曲线仅支持P-256/P-384/P-521")
	}
	result, err := key.ECDH()
	if err != nil {
		return nil, fmt.Errorf("ECDH私钥无效：%w", err)
	}
	if sec1.PublicKey.BitLength != 0 && (sec1.PublicKey.BitLength != len(sec1.PublicKey.Bytes)*8 || !bytes.Equal(sec1.PublicKey.Bytes, result.PublicKey().Bytes())) {
		return nil, fmt.Errorf("SEC1附带公钥与实际私钥不匹配")
	}
	expectedOID := ""
	switch result.Curve() {
	case ecdh.P256():
		expectedOID = "1.2.840.10045.3.1.7"
	case ecdh.P384():
		expectedOID = "1.3.132.0.34"
	case ecdh.P521():
		expectedOID = "1.3.132.0.35"
	}
	if len(sec1.PrivateKey) != (key.Curve.Params().N.BitLen()+7)/8 || (len(sec1.NamedCurveOID) != 0 && sec1.NamedCurveOID.String() != expectedOID) {
		return nil, fmt.Errorf("SEC1标量长度或内层命名曲线与实际私钥不一致")
	}
	return result, nil
}

func cmsPDFParseKeyAgree(n cmsPDFBERNode) (cmsPDFKeyAgree, error) {
	var k cmsPDFKeyAgree
	if n.tag != 161 || len(n.children) < 4 || len(n.children) > 5 {
		return k, fmt.Errorf("KeyAgreeRecipientInfo字段错误")
	}
	var version int
	if err := cmsPDFNodeDecode(n.children[0], &version, "KARI版本"); err != nil || version != 3 {
		return k, fmt.Errorf("KeyAgreeRecipientInfo版本必须为3")
	}
	originator := n.children[1]
	if originator.tag != 160 || len(originator.children) != 1 || originator.children[0].tag != 161 {
		return k, fmt.Errorf("ECDH仅支持显式originator中的originatorKey")
	}
	public := originator.children[0]
	if len(public.children) != 2 {
		return k, fmt.Errorf("OriginatorPublicKey字段错误")
	}
	var publicAlg pkix.AlgorithmIdentifier
	if err := cmsPDFNodeDecode(public.children[0], &publicAlg, "OriginatorPublicKey算法"); err != nil {
		return k, err
	}
	if publicAlg.Algorithm.String() != "1.2.840.10045.2.1" {
		return k, fmt.Errorf("OriginatorPublicKey必须为id-ecPublicKey")
	}
	params := publicAlg.Parameters.FullBytes
	if len(params) != 0 && !bytes.Equal(params, []byte{5, 0}) {
		if err := strictDER2026(params, &k.curveOID, "发起者命名曲线"); err != nil {
			return k, err
		}
		switch k.curveOID.String() {
		case "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35":
		default:
			return k, fmt.Errorf("发起者显式EC域参数或未知曲线不受支持")
		}
	}
	var point asn1.BitString
	if err := cmsPDFNodeDecode(public.children[1], &point, "发起者公钥点"); err != nil || point.BitLength != len(point.Bytes)*8 {
		return k, fmt.Errorf("发起者公钥点BIT STRING错误")
	}
	k.originator = point.Bytes
	if len(k.originator) < 1 || k.originator[0] != 4 {
		return k, fmt.Errorf("ECDH发起者仅支持未压缩曲线点")
	}
	pos := 2
	if n.children[pos].tag == 161 {
		ukm := n.children[pos]
		if len(ukm.children) != 1 {
			return k, fmt.Errorf("UKM必须为单一显式OCTET STRING")
		}
		var err error
		k.ukm, err = cmsPDFBEROctets(ukm.children[0], 4, 4096)
		if err != nil {
			return k, err
		}
		k.ukmPresent = true
		pos++
	}
	if pos+2 != len(n.children) {
		return k, fmt.Errorf("KeyAgreeRecipientInfo可选字段或顺序错误")
	}
	if err := cmsPDFNodeDecode(n.children[pos], &k.algorithm, "ECDH密钥加密算法"); err != nil {
		return k, err
	}
	switch k.algorithm.Algorithm.String() {
	case "1.3.133.16.840.63.0.2", "1.3.133.16.840.63.0.3":
		k.hash = crypto.SHA1
	case "1.3.132.1.11.0", "1.3.132.1.14.0":
		k.hash = crypto.SHA224
	case "1.3.132.1.11.1", "1.3.132.1.14.1":
		k.hash = crypto.SHA256
	case "1.3.132.1.11.2", "1.3.132.1.14.2":
		k.hash = crypto.SHA384
	case "1.3.132.1.11.3", "1.3.132.1.14.3":
		k.hash = crypto.SHA512
	default:
		return k, fmt.Errorf("仅支持RFC5753标准/余因子ECDH SHA1/224/256/384/512 KDF")
	}
	// The supported NIST prime curves all have cofactor 1, so cofactor ECDH is
	// mathematically the same operation; this is not true for arbitrary curves.
	if err := strictDER2026(k.algorithm.Parameters.FullBytes, &k.wrap, "ECDH KeyWrapAlgorithm"); err != nil {
		return k, err
	}
	if len(k.wrap.Parameters.FullBytes) != 0 {
		return k, fmt.Errorf("RFC5753 AES-wrap参数必须省略")
	}
	switch k.wrap.Algorithm.String() {
	case "2.16.840.1.101.3.4.1.5":
		k.kekBytes = 16
	case "2.16.840.1.101.3.4.1.25":
		k.kekBytes = 24
	case "2.16.840.1.101.3.4.1.45":
		k.kekBytes = 32
	default:
		return k, fmt.Errorf("ECDH仅支持RFC3394 AES128/192/256-wrap")
	}
	keys := n.children[pos+1]
	if keys.tag != 48 || len(keys.children) < 1 || len(keys.children) > 64 {
		return k, fmt.Errorf("RecipientEncryptedKeys须含1..64项")
	}
	for _, item := range keys.children {
		if item.tag != 48 || len(item.children) != 2 {
			return k, fmt.Errorf("RecipientEncryptedKey字段错误")
		}
		// Identifier must remain exact DER for exact issuer/serial or SKI matching.
		var id asn1.RawValue
		if err := cmsPDFNodeDecode(item.children[0], &id, "KARI收件人标识"); err != nil {
			return k, err
		}
		encrypted, err := cmsPDFBEROctets(item.children[1], 4, 40)
		if err != nil {
			return k, err
		}
		if len(encrypted) != 24 && len(encrypted) != 32 && len(encrypted) != 40 {
			return k, fmt.Errorf("AES-wrap密文须为24/32/40字节")
		}
		k.keys = append(k.keys, cmsPDFKeyAgreeKey{id, encrypted})
	}
	return k, nil
}

func cmsPDFAESUnwrap(kek, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < 24 || len(ciphertext)%8 != 0 || len(ciphertext) > 40 {
		return nil, fmt.Errorf("AES-wrap长度错误")
	}
	out := append([]byte(nil), ciphertext...)
	n := len(out)/8 - 1
	var b [16]byte
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			binary.BigEndian.PutUint64(b[:8], binary.BigEndian.Uint64(out[:8])^uint64(n*j+i))
			copy(b[8:], out[i*8:(i+1)*8])
			block.Decrypt(b[:], b[:])
			copy(out[:8], b[:8])
			copy(out[i*8:(i+1)*8], b[8:])
		}
	}
	if subtle.ConstantTimeCompare(out[:8], []byte{166, 166, 166, 166, 166, 166, 166, 166}) != 1 {
		clear(out)
		clear(b[:])
		return nil, fmt.Errorf("AES-wrap完整性校验失败")
	}
	result := append([]byte(nil), out[8:]...)
	clear(out)
	clear(b[:])
	return result, nil
}

func cmsPDFECDHUnwrap(k cmsPDFKeyAgree, key *ecdh.PrivateKey, encrypted []byte, executions ...*[]observer.Step) ([]byte, string, error) {
	var trace *[]observer.Step
	if len(executions) > 0 {
		trace = executions[0]
	}
	expectedOID := ""
	switch key.Curve() {
	case ecdh.P256():
		expectedOID = "1.2.840.10045.3.1.7"
	case ecdh.P384():
		expectedOID = "1.3.132.0.34"
	case ecdh.P521():
		expectedOID = "1.3.132.0.35"
	default:
		return nil, "", fmt.Errorf("ECDH曲线不支持")
	}
	if len(k.curveOID) != 0 && k.curveOID.String() != expectedOID {
		return nil, "", fmt.Errorf("发起者与收件人命名曲线不一致")
	}
	pub, err := key.Curve().NewPublicKey(k.originator)
	if err != nil {
		return nil, "", fmt.Errorf("发起者公钥点不在收件人曲线上")
	}
	z, err := key.ECDH(pub)
	if err != nil {
		return nil, "", fmt.Errorf("ECDH协商失败")
	}
	defer clear(z)
	var steps []observer.Step
	if trace != nil {
		steps = append(steps, observer.Step{Title: "PDF ECDH实际共享秘密", Formula: "Z=ECDH(d_recipient,Q_originator)", Principle: "使用原CMS发起者公钥与本次配对的收件人私钥执行一次Go ECDH；支持的NIST素数曲线余因子均为1。原语未提供内部点乘轮次，不能伪造。", Values: []observer.Value{observer.Text("命名曲线OID", expectedOID), observer.Bytes("实际发起者未压缩公钥", k.originator), observer.Bytes("实际收件人未压缩公钥", key.PublicKey().Bytes()), observer.Bytes("实际ECDH共享秘密Z", z)}})
	}
	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(k.kekBytes*8))
	lengthDER, _ := asn1.Marshal(length)
	shared := cmsPDFSharedInfo{KeyInfo: k.wrap, SuppPubInfo: asn1.RawValue{Class: 2, Tag: 2, IsCompound: true, Bytes: lengthDER}}
	if k.ukmPresent {
		ukmDER, _ := asn1.Marshal(k.ukm)
		shared.EntityUInfo = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: ukmDER}
	}
	sharedDER, err := asn1.Marshal(shared)
	if err != nil {
		return nil, "", err
	}
	kek := make([]byte, 0, k.kekBytes)
	defer func() { clear(kek) }()
	var kdfValues []observer.Value
	if trace != nil {
		kdfValues = append(kdfValues, observer.Bytes("实际ECC-CMS-SharedInfo DER", sharedDER), observer.Text("摘要算法", k.hash.String()), observer.Text("目标KEK长度(位)", fmt.Sprint(k.kekBytes*8)))
	}
	for counter := uint32(1); len(kek) < k.kekBytes; counter++ {
		h := k.hash.New()
		h.Write(z)
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], counter)
		h.Write(c[:])
		h.Write(sharedDER)
		sum := h.Sum(nil)
		if trace != nil {
			kdfValues = append(kdfValues, observer.Bytes(fmt.Sprintf("实际KDF摘要块%d", counter), sum))
		}
		take := min(len(sum), k.kekBytes-len(kek))
		kek = append(kek, sum[:take]...)
		clear(sum)
	}
	cek, err := cmsPDFAESUnwrap(kek, encrypted)
	if err == nil && trace != nil {
		kdfValues = append(kdfValues, observer.Bytes("实际截取KEK", kek))
		steps = append(steps, observer.Step{Title: "PDF ECDH实际X9.63派生", Formula: "K_i=Hash(Z || I2OSP(i,4) || DER(ECC-CMS-SharedInfo)); KEK=(K_1||K_2||…)[0:keyBytes]", Principle: "SharedInfo按RFC5753由原AES-wrap算法、实际可选UKM及32位大端目标位长组成；以上摘要块直接采自本次真实KDF调用，无额外重算。", Values: kdfValues}, observer.Step{Title: "PDF实际AES密钥解包", Formula: "(A,R)=RFC3394.AES-Unwrap(KEK,encryptedKey); accept iff A=A6A6A6A6A6A6A6A6", Principle: "复用本次解包结果；校验寄存器通过后才取得CEK。此校验只保护被包装密钥，不能推导整个PDF的内容认证或签名可信。", Values: []observer.Value{observer.Bytes("原始包装密钥密文", encrypted), observer.Bytes("实际解包内容密钥CEK", cek), observer.Text("密钥包装完整性校验", "通过")}})
		*trace = append(*trace, steps...)
	}
	return cek, fmt.Sprintf("ECDH(%s,X9.63-%s,AES-%d-wrap,UKM=%dbytes)", expectedOID, k.hash, k.kekBytes*8, len(k.ukm)), err
}

func cmsPDFCertECDH(cert *smx509.Certificate, key *ecdh.PrivateKey) error {
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("ECDH收件人证书不是EC公钥")
	}
	expected, err := pub.ECDH()
	if err != nil || !expected.Equal(key.PublicKey()) {
		return fmt.Errorf("ECDH私钥与收件人证书不匹配")
	}
	hasUsage := false
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
			hasUsage = true
			break
		}
	}
	if hasUsage && cert.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
		return fmt.Errorf("ECDH证书KeyUsage未允许keyAgreement")
	}
	return nil
}
