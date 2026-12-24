package main

// Container profile checks are deliberately separate from signature mathematics
// and from trust. Sources: RFC 9881, RFC 9909 and RFC 9935. No chain building,
// identity authentication, revocation lookup or KEM operation is performed here.
import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strconv"
	"strings"

	"github.com/emmansun/gmsm/smx509"
)

type pqcProfile struct {
	Name               string `json:"name"`
	OID                string `json:"oid"`
	Family             string `json:"family"`
	PublicKeyBytes     int    `json:"expectedPublicKeyBytes"`
	SignatureBytes     int    `json:"expectedSignatureBytes,omitempty"`
	SignatureSupported bool   `json:"pqcSignatureSupported"`
	Forbidden          bool   `json:"forbiddenInX509,omitempty"`
}

func pqcAlgorithm(oid asn1.ObjectIdentifier) pqcProfile {
	s := oid.String()
	p := pqcProfile{Name: s, OID: s, Family: "other"}
	if strings.HasPrefix(s, "2.16.840.1.101.3.4.4.") {
		n, _ := strconv.Atoi(strings.TrimPrefix(s, "2.16.840.1.101.3.4.4."))
		if n >= 1 && n <= 3 {
			p.Name = []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}[n-1]
			p.Family = "ML-KEM"
			p.PublicKeyBytes = []int{800, 1184, 1568}[n-1]
		}
		return p
	}
	if !strings.HasPrefix(s, "2.16.840.1.101.3.4.3.") {
		return p
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(s, "2.16.840.1.101.3.4.3."))
	if (n >= 17 && n <= 19) || (n >= 32 && n <= 34) {
		i := n - 17
		if n >= 32 {
			i = n - 32
			p.Forbidden = true
		}
		p.Name = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}[i]
		p.Family = "ML-DSA"
		if p.Forbidden {
			p.Name = "Hash" + p.Name
		}
		p.PublicKeyBytes = []int{1312, 1952, 2592}[i]
		p.SignatureBytes = []int{2420, 3309, 4627}[i]
		p.SignatureSupported = !p.Forbidden
	} else if (n >= 20 && n <= 31) || (n >= 35 && n <= 46) {
		i := n - 20
		if n >= 35 {
			i = n - 35
		}
		p.Name = "SLH-DSA-" + []string{"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f", "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"}[i]
		p.Family = "SLH-DSA"
		p.PublicKeyBytes = []int{32, 32, 48, 48, 64, 64}[i%6]
		p.SignatureBytes = []int{7856, 17088, 16224, 35664, 29792, 49856}[i%6]
		p.SignatureSupported = n < 35
		if n >= 35 {
			p.Name = "Hash" + p.Name
			p.Family = "HashSLH-DSA"
		}
	}
	return p
}

// encoding/asn1 struct decoding can ignore extra SEQUENCE fields. Check the
// field inventory explicitly before decoding AlgorithmIdentifier and SPKI.
func pqcSequence(der []byte) ([]asn1.RawValue, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != 0 || seq.Tag != 16 || !seq.IsCompound {
		return nil, fmt.Errorf("不是单一 DER SEQUENCE")
	}
	var result []asn1.RawValue
	for data := seq.Bytes; len(data) > 0; {
		var field asn1.RawValue
		rest, err = asn1.Unmarshal(data, &field)
		if err != nil || len(rest) >= len(data) {
			return nil, fmt.Errorf("DER 字段损坏")
		}
		result = append(result, field)
		data = rest
	}
	return result, nil
}

func pqcAI(der []byte) (pkix.AlgorithmIdentifier, error) {
	var ai pkix.AlgorithmIdentifier
	fields, err := pqcSequence(der)
	if err != nil || len(fields) < 1 || len(fields) > 2 {
		return ai, fmt.Errorf("AlgorithmIdentifier 字段数错误")
	}
	rest, err := asn1.Unmarshal(der, &ai)
	if err != nil || len(rest) > 0 {
		return ai, fmt.Errorf("AlgorithmIdentifier DER 错误")
	}
	return ai, nil
}

func pqcSPKI(der []byte) (pkix.AlgorithmIdentifier, asn1.BitString, error) {
	var key asn1.BitString
	var ai pkix.AlgorithmIdentifier
	fields, err := pqcSequence(der)
	if err != nil || len(fields) != 2 {
		return ai, key, fmt.Errorf("SPKI 必须且只能包含算法和公钥位串")
	}
	ai, err = pqcAI(fields[0].FullBytes)
	if err != nil {
		return ai, key, err
	}
	rest, err := asn1.Unmarshal(fields[1].FullBytes, &key)
	if err != nil || len(rest) > 0 {
		return ai, key, fmt.Errorf("SPKI 公钥位串错误")
	}
	return ai, key, nil
}

func pqcDecode(value, label string, maximum int) ([]byte, error) {
	if len(value) > ((maximum+2)/3)*4 {
		return nil, fmt.Errorf("%s 超过 %d 字节 DER 上限", label, maximum)
	}
	der, err := decode(value, label)
	if err != nil {
		return nil, err
	}
	if len(der) > maximum {
		return nil, fmt.Errorf("%s 超过大小上限", label)
	}
	return der, nil
}

func handlePQCInspect(req request) (map[string]any, error) {
	der, err := pqcDecode(req.Certificate, "证书", 1<<20)
	if err != nil {
		return nil, err
	}
	outer, err := pqcSequence(der)
	if err != nil || len(outer) != 3 {
		return nil, fmt.Errorf("X.509 证书必须是三个字段的单一 DER SEQUENCE")
	}
	sigAI, err := pqcAI(outer[1].FullBytes)
	if err != nil {
		return nil, err
	}
	var sigBits asn1.BitString
	if rest, e := asn1.Unmarshal(outer[2].FullBytes, &sigBits); e != nil || len(rest) != 0 || sigBits.BitLength != len(sigBits.Bytes)*8 {
		return nil, fmt.Errorf("证书签名必须是字节对齐的 BIT STRING")
	}
	cert, err := smx509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("X.509 DER 解析失败：%w", err)
	}
	spkiAI, subjectBits, err := pqcSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	tbs, err := pqcSequence(cert.RawTBSCertificate)
	if err != nil {
		return nil, err
	}
	sigIndex := 1
	if len(tbs) > 0 && tbs[0].Class == 2 && tbs[0].Tag == 0 {
		sigIndex = 2
	}
	if len(tbs) <= sigIndex || !bytes.Equal(tbs[sigIndex].FullBytes, outer[1].FullBytes) {
		return nil, fmt.Errorf("证书内外签名 AlgorithmIdentifier 不一致")
	}
	// The upstream parser allows unknown public key algorithms and may leave
	// unconsumed TBS fields. Do not treat appended or duplicate fields as DER-valid.
	required := sigIndex + 5
	if len(tbs) < required {
		return nil, fmt.Errorf("TBSCertificate 必填字段缺失")
	}
	lastTag := 0
	for _, field := range tbs[required:] {
		if field.Class != 2 || field.Tag <= lastTag || field.Tag > 3 || field.Tag < 1 ||
			(field.Tag == 3) != field.IsCompound || cert.Version == 1 || (cert.Version == 2 && field.Tag == 3) {
			return nil, fmt.Errorf("TBSCertificate 存在重复、未知、乱序或版本不允许的附加字段")
		}
		lastTag = field.Tag
	}
	subject := pqcAlgorithm(spkiAI.Algorithm)
	signature := pqcAlgorithm(sigAI.Algorithm)
	checks := []map[string]any{}
	valid := true
	check := func(name string, pass bool, detail string) {
		checks = append(checks, map[string]any{"name": name, "passed": pass, "detail": detail})
		if !pass {
			valid = false
		}
	}
	notes := []string{"本页仅检查已列出的算法容器约束和可选签名数学关系；不构建证书链、不核验身份/有效期/吊销、不建立信任，也不执行 ML-KEM 封装。", "提供的签发者公钥由用户指定；即使自签或签名数学验证通过，也不能证明该公钥或证书可信。"}
	checkKey := func(label string, ai pkix.AlgorithmIdentifier, key asn1.BitString, p pqcProfile) {
		check(label+"字节对齐", key.BitLength == len(key.Bytes)*8, "SPKI 必须是完整字节的原始公钥位串")
		if p.Family == "other" {
			notes = append(notes, label+"不是本页已列明的 PQC 公钥算法；不作 PQC 配置合规断言。")
			return
		}
		check(label+"算法参数", len(ai.Parameters.FullBytes) == 0, "RFC 要求参数 absent，NULL 也不允许")
		check(label+"算法配置", !p.Forbidden, "RFC 9881 不允许 HashML-DSA 用于 X.509")
		check(label+"公钥长度", len(key.Bytes) == p.PublicKeyBytes, fmt.Sprintf("实际 %d 字节；%s 要求 %d 字节", len(key.Bytes), p.Name, p.PublicKeyBytes))
		if p.Family == "ML-KEM" && len(key.Bytes) == p.PublicKeyBytes {
			canonical := true
			for i := 0; i < len(key.Bytes)-32; i += 3 {
				a := int(key.Bytes[i]) | int(key.Bytes[i+1]&15)<<8
				b := int(key.Bytes[i+1]>>4) | int(key.Bytes[i+2])<<4
				if a >= 3329 || b >= 3329 {
					canonical = false
					break
				}
			}
			check(label+"ML-KEM 编码", canonical, "FIPS 203 公钥系数必须小于 3329；此项不是封装测试")
		}
	}
	checkKey("主体", spkiAI, subjectBits, subject)
	if signature.Family != "other" {
		check("签名算法参数", len(sigAI.Parameters.FullBytes) == 0, "PQC 签名算法参数必须 absent")
		check("签名用途", signature.Family != "ML-KEM" && !signature.Forbidden, "ML-KEM 不是签名算法；HashML-DSA 不允许用于 X.509")
		if signature.SignatureBytes > 0 {
			check("签名长度", len(cert.Signature) == signature.SignatureBytes, fmt.Sprintf("实际 %d 字节；算法要求 %d 字节", len(cert.Signature), signature.SignatureBytes))
		}
	}
	kuPresent := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
			kuPresent = true
			var bits asn1.BitString
			if rest, e := asn1.Unmarshal(ext.Value, &bits); e != nil || len(rest) > 0 || bits.BitLength > 9 {
				check("keyUsage 编码", false, "keyUsage 含未知位或非单一 DER 位串")
			}
		}
	}
	if subject.Family != "other" && kuPresent {
		allowed := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		if subject.Family == "ML-KEM" {
			allowed = x509.KeyUsageKeyEncipherment
		}
		check("keyUsage 用途", cert.KeyUsage != 0 && cert.KeyUsage & ^allowed == 0, fmt.Sprintf("实际位掩码 %d；允许非空子集 %d；用途规则只针对主体公钥", cert.KeyUsage, allowed))
	} else if !kuPresent {
		notes = append(notes, "证书没有 keyUsage 扩展；未将缺少该扩展误判为算法用途冲突。")
	}
	var verified any
	attempted := false
	status := "not-requested"
	var issuerProfile any
	if req.PublicKey != "" {
		issuerDER, e := pqcDecode(req.PublicKey, "签发者 SPKI", 64<<10)
		if e != nil {
			return nil, e
		}
		issuerAI, issuerBits, e := pqcSPKI(issuerDER)
		if e != nil {
			return nil, fmt.Errorf("签发者 SPKI：%w", e)
		}
		ip := pqcAlgorithm(issuerAI.Algorithm)
		issuerProfile = ip
		checkKey("签发者", issuerAI, issuerBits, ip)
		// gmsm v0.43.0's generic X.509 SLH verifier dispatches by public-key
		// family, not by the exact declared signature OID. Same-size SHA2/SHAKE
		// parameter sets therefore need this strict issuer/signature contract.
		// The SUBJECT key is intentionally not compared: mixed certificates
		// (including a ML-KEM subject signed by RSA/ML-DSA) remain supported.
		if ip.Family != "ML-KEM" && (signature.SignatureBytes > 0 || ip.SignatureBytes > 0) {
			check("签发者与签名算法一致", issuerAI.Algorithm.Equal(sigAI.Algorithm), "PQC 签发者 SPKI 与签名 OID 必须精确一致；不混用纯/预哈希或 SHA2/SHAKE/不同参数集")
		}
		switch {
		case !valid:
			status = "profile-invalid"
			notes = append(notes, "存在已列明的容器配置错误，未把该证书作为合规容器执行验签。")
		case ip.Family == "ML-KEM":
			status = "not-a-signature-key"
			notes = append(notes, "ML-KEM 公钥只能用于密钥封装，不能用于证书签名验证。")
		case ip.Family == "HashSLH-DSA" || signature.Family == "HashSLH-DSA":
			status = "unsupported"
			notes = append(notes, "HashSLH-DSA 的 OID/长度/用途已检查；当前固定引擎仅实现纯 SLH-DSA 验签，不会用纯模式替代预哈希模式。")
		case cert.SignatureAlgorithm == smx509.UnknownSignatureAlgorithm:
			status = "unsupported"
			notes = append(notes, "签名算法不受当前引擎支持，未执行签名数学验证。")
		default:
			issuer, e := smx509.ParsePKIXPublicKey(issuerDER)
			if e != nil {
				return nil, fmt.Errorf("签发者公钥解析失败：%w", e)
			}
			attempted = true
			e = (&smx509.Certificate{PublicKey: issuer}).CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
			verified = e == nil
			status = "verified"
			if e != nil {
				status = "failed"
				notes = append(notes, "签名数学验证失败："+e.Error())
			}
		}
	}
	if subject.Family == "HashSLH-DSA" || signature.Family == "HashSLH-DSA" {
		notes = append(notes, "HashSLH-DSA：支持容器配置检查，不支持该预哈希签名算法的数学验证。")
	}
	if subject.Family == "other" && signature.Family == "other" {
		notes = append(notes, "主体及签名均非已识别 PQC 算法；常规证书请同时使用原证书分析页面。")
	}
	summary := "已完成所列容器约束检查；未提供签发者公钥，未验签"
	if !valid {
		summary = "所列容器约束检查发现问题；不是合规或信任结论"
	} else if attempted && verified == true {
		summary = "所列容器约束检查通过；签名数学关系成立，但未建立证书信任"
	} else if attempted {
		summary = "所列容器约束检查通过；签名数学验证失败"
	} else if req.PublicKey != "" {
		summary = "所列容器约束检查完成；签名数学验证未执行（参见状态与说明）"
	}
	return map[string]any{"summary": summary, "profileValid": valid, "verified": verified, "verificationAttempted": attempted, "signatureStatus": status, "trusted": false, "subject": cert.Subject.String(), "issuer": cert.Issuer.String(), "serialNumber": cert.SerialNumber.String(), "subjectAlgorithm": subject, "signatureAlgorithm": signature, "issuerAlgorithm": issuerProfile, "publicKeyBytes": len(subjectBits.Bytes), "signatureBytes": len(cert.Signature), "keyUsagePresent": kuPresent, "keyUsage": int(cert.KeyUsage), "checks": checks, "notes": notes}, nil
}
