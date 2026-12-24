package pkcs7

// Controlled application extension. Inspection retains received signedAttrs;
// detailed verification never repairs/re-encodes the bytes that are signed.
import (
	"bytes"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/smx509"
)

type SignedDataEncoding struct {
	ContentType, EncapsulatedContentType asn1.ObjectIdentifier
	ContentPresent                       bool
	// Each entry is the original context-tagged signedAttrs, or nil.
	SignerAttributes [][]byte
}

// InspectSignedDataEncoding examines only ASN.1 structure, with the same BER
// depth/node limits as Parse. It rejects trailing bytes rather than ignoring
// them. BER envelope lengths are allowed; protected attributes stay original.
func InspectSignedDataEncoding(data []byte) (SignedDataEncoding, error) {
	var result SignedDataEncoding
	obj, end, err := readObject(data, 0)
	if err != nil {
		return result, err
	}
	if end != len(data) {
		return result, errors.New("pkcs7: trailing bytes after ContentInfo")
	}
	ci, ok := obj.(asn1Structured)
	if !ok || !bytes.Equal(ci.tagBytes, []byte{48}) || len(ci.content) != 2 {
		return result, errors.New("pkcs7: invalid ContentInfo")
	}
	decode := func(obj asn1Object, out any) error {
		var encoded bytes.Buffer
		if err := obj.EncodeTo(&encoded); err != nil {
			return err
		}
		rest, err := asn1.Unmarshal(encoded.Bytes(), out)
		if err == nil && len(rest) != 0 {
			return errors.New("pkcs7: trailing ASN.1 value")
		}
		return err
	}
	if err = decode(ci.content[0], &result.ContentType); err != nil {
		return result, err
	}
	if !result.ContentType.Equal(OIDSignedData) && !result.ContentType.Equal(SM2OIDSignedData) {
		return result, errors.New("pkcs7: input is not SignedData")
	}
	wrapper, ok := ci.content[1].(asn1Structured)
	if !ok || !bytes.Equal(wrapper.tagBytes, []byte{160}) || len(wrapper.content) != 1 {
		return result, errors.New("pkcs7: invalid SignedData wrapper")
	}
	sd, ok := wrapper.content[0].(asn1Structured)
	if !ok || !bytes.Equal(sd.tagBytes, []byte{48}) || len(sd.content) < 4 {
		return result, errors.New("pkcs7: invalid SignedData fields")
	}
	content, ok := sd.content[2].(asn1Structured)
	if !ok || !bytes.Equal(content.tagBytes, []byte{48}) || len(content.content) < 1 || len(content.content) > 2 {
		return result, errors.New("pkcs7: invalid encapsulated content")
	}
	if err = decode(content.content[0], &result.EncapsulatedContentType); err != nil {
		return result, err
	}
	result.ContentPresent = len(content.content) == 2
	if result.ContentPresent {
		v, valid := content.content[1].(asn1Structured)
		if !valid || !bytes.Equal(v.tagBytes, []byte{160}) || len(v.content) != 1 {
			return result, errors.New("pkcs7: invalid content wrapper")
		}
	}
	signers, ok := sd.content[len(sd.content)-1].(asn1Structured)
	if !ok || !bytes.Equal(signers.tagBytes, []byte{49}) {
		return result, errors.New("pkcs7: invalid signerInfos")
	}
	if len(signers.content) > 128 {
		return result, errors.New("pkcs7: more than 128 signers are not supported")
	}
	for _, value := range signers.content {
		signer, valid := value.(asn1Structured)
		if !valid || !bytes.Equal(signer.tagBytes, []byte{48}) || len(signer.content) < 5 {
			return result, errors.New("pkcs7: invalid SignerInfo")
		}
		var attrs []byte
		if a, has := signer.content[3].(asn1Structured); has && bytes.Equal(a.tagBytes, []byte{160}) {
			attrs = a.original
		}
		result.SignerAttributes = append(result.SignerAttributes, attrs)
	}
	return result, nil
}

type SignerVerification struct {
	Certificate                                        *smx509.Certificate
	SignatureAlgorithmName                             string
	DigestStatus, DigestDetail                         string
	ExpectedDigest, ActualDigest                       []byte
	SignatureStatus, SignatureDetail                   string
	AttributesStatus, AttributesDetail                 string
	AttributesEncodingStatus, AttributesEncodingDetail string
	SigningTimeStatus, SigningTimeDetail               string
	SigningTime                                        time.Time
	ActualSignatureInput                               []byte
	SignatureInputSource                               string
	Verified                                           bool
}

// VerifySignerDetailed separates the original content digest and the one real
// mathematical signature check. A content-digest mismatch does not conceal
// whether signedAttrs itself was signed correctly. No trust roots are assumed.
func (p7 *PKCS7) VerifySignerDetailed(index int, encoding SignedDataEncoding, contentAvailable bool) SignerVerification {
	r := SignerVerification{DigestStatus: "not-checked", SignatureStatus: "not-checked", AttributesStatus: "not-applicable", AttributesEncodingStatus: "not-applicable", SigningTimeStatus: "not-present"}
	if index < 0 || index >= len(p7.Signers) || len(encoding.SignerAttributes) != len(p7.Signers) {
		r.SignatureStatus, r.SignatureDetail = "invalid", "pkcs7: signer index or original encoding does not match"
		return r
	}
	signer := p7.Signers[index]
	r.Certificate = getCertFromCertsByIssuerAndSerial(p7.Certificates, signer.IssuerAndSerialNumber)
	input := p7.Content
	r.SignatureInputSource = "content"
	rawAttrs := encoding.SignerAttributes[index]
	if rawAttrs != nil {
		r.SignatureInputSource = "signedAttributes"
		r.AttributesStatus = "valid"
		tbs, compatible, err := originalSignedAttributesDER(rawAttrs)
		canonical, canonicalErr := marshalAttributes(signer.AuthenticatedAttributes)
		if err != nil || canonicalErr != nil || !bytes.Equal(tbs, canonical) || len(signer.AuthenticatedAttributes) == 0 {
			r.AttributesStatus, r.AttributesDetail = "invalid", "pkcs7: original signedAttrs values/order cannot be retained in the required DER SET; refusing repaired protected values"
			r.AttributesEncodingStatus, r.AttributesEncodingDetail = "invalid", r.AttributesDetail
			r.SignatureStatus, r.SignatureDetail = "not-checked", r.AttributesDetail
			return r
		}
		r.AttributesEncodingStatus = "valid"
		if compatible {
			r.AttributesEncodingStatus = "non-der-compatible"
			r.AttributesEncodingDetail = "收到的signedAttrs采用BER外层包装；按签名规则形成DER SET标签与长度，属性值及顺序逐字节保留。接收编码不等于DER编码符合性通过"
		}
		r.ActualSignatureInput, r.SignatureInputSource = tbs, "signedAttributes"
		input = tbs
		counts := map[string]int{}
		for _, attr := range signer.AuthenticatedAttributes {
			counts[attr.Type.String()]++
		}
		if counts[OIDAttributeMessageDigest.String()] != 1 || counts[OIDAttributeContentType.String()] != 1 || counts[OIDAttributeSigningTime.String()] > 1 {
			r.AttributesStatus, r.AttributesDetail = "invalid", "pkcs7: required signedAttrs missing or duplicated"
		}
		var ct asn1.ObjectIdentifier
		if err := unmarshalDetailedAttribute(signer.AuthenticatedAttributes, OIDAttributeContentType, &ct); err != nil || !ct.Equal(encoding.EncapsulatedContentType) {
			r.AttributesStatus, r.AttributesDetail = "invalid", "pkcs7: signed content-type does not match encapsulated content-type"
		}
		if err := unmarshalDetailedAttribute(signer.AuthenticatedAttributes, OIDAttributeMessageDigest, &r.ExpectedDigest); err != nil {
			r.DigestStatus, r.DigestDetail = "invalid", err.Error()
		} else if !contentAvailable {
			r.DigestStatus, r.DigestDetail = "missing-material", "pkcs7: detached content was not supplied"
		} else if hash, err := getHashForOID(signer.DigestAlgorithm.Algorithm); err != nil {
			r.DigestStatus, r.DigestDetail = "unsupported", err.Error()
		} else {
			h := newHash(hash, signer.DigestAlgorithm.Algorithm)
			_, _ = h.Write(p7.Content)
			r.ActualDigest = h.Sum(nil)
			r.DigestStatus = "valid"
			if subtle.ConstantTimeCompare(r.ExpectedDigest, r.ActualDigest) != 1 {
				r.DigestStatus, r.DigestDetail = "invalid", "pkcs7: content message-digest mismatch"
			}
			observer.Emit(p7.operationObserver, observer.Step{Title: "CMS实际原文摘要核对", Formula: "computed=H(actualContent); computed==signed message-digest", Principle: "本次真实内容摘要与接收属性分别呈现，不额外重算。", Values: []observer.Value{observer.Bytes("实际content", p7.Content), observer.Bytes("实际computed", r.ActualDigest), observer.Bytes("接收message-digest", r.ExpectedDigest)}})
		}
		if counts[OIDAttributeSigningTime.String()] == 1 {
			if err := unmarshalDetailedAttribute(signer.AuthenticatedAttributes, OIDAttributeSigningTime, &r.SigningTime); err != nil {
				r.SigningTimeStatus, r.SigningTimeDetail = "invalid", err.Error()
			} else {
				r.SigningTimeStatus = "valid"
				if r.Certificate != nil && (r.SigningTime.Before(r.Certificate.NotBefore) || r.SigningTime.After(r.Certificate.NotAfter)) {
					r.SigningTimeStatus, r.SigningTimeDetail = "invalid", "pkcs7: signing time is outside signer certificate validity"
				}
			}
		}
	} else {
		r.DigestStatus = "not-applicable"
		if !contentAvailable {
			r.SignatureStatus, r.SignatureDetail = "missing-material", "pkcs7: detached content was not supplied"
			return r
		}
	}
	if r.Certificate == nil {
		r.SignatureStatus, r.SignatureDetail = "missing-material", "pkcs7: signer certificate missing or ambiguous"
		return r
	}
	algorithm, err := getSignatureAlgorithm(signer.DigestEncryptionAlgorithm, signer.DigestAlgorithm)
	if err != nil {
		r.SignatureStatus, r.SignatureDetail = "unsupported", err.Error()
		return r
	}
	r.SignatureAlgorithmName = algorithm.String()
	observer.Emit(p7.operationObserver, observer.Step{Title: "CMS实际验签字节", Formula: "Verify(certificate.publicKey,DER-SET(signedAttrs) or actualContent,receivedSignature)", Principle: "存在属性时按签名规则使用DER SET；收到的[0]包装另行保留，属性值及顺序不修改；BER包装兼容与编码符合性分开。无属性时使用本次真实内容，证书链独立判断。", Values: []observer.Value{observer.Bytes("实际TBS", input), observer.Bytes("接收signature", signer.EncryptedDigest), observer.Text("signatureAlgorithm", algorithm.String())}})
	err = r.Certificate.CheckSignatureWithObserver(algorithm, input, signer.EncryptedDigest, p7.operationObserver)
	r.SignatureStatus = "valid"
	if err != nil {
		r.SignatureStatus, r.SignatureDetail = "invalid", err.Error()
	}
	observer.Emit(p7.operationObserver, observer.Step{Title: "CMS实际验签结果", Formula: "verified=(原生CheckSignature错误为空)", Principle: "本次唯一数学验签调用，不能替代原文摘要、证书链、用途或撤销结论。", Values: []observer.Value{observer.Text("实际verified", fmt.Sprint(err == nil))}})
	r.Verified = r.SignatureStatus == "valid" && (r.DigestStatus == "valid" || r.DigestStatus == "not-applicable") && (r.AttributesStatus == "valid" || r.AttributesStatus == "not-applicable") && r.SigningTimeStatus != "invalid"
	return r
}

// GB/T35275 signedAttrs calculation and RFC5652 5.4 require the DER SET
// encoding. Legacy BER [0] wrappers can be unambiguously represented with a
// DER SET header while retaining every original child byte. We do not repair
// child encodings, attribute values or ordering to make a signature pass.
func originalSignedAttributesDER(raw []byte) ([]byte, bool, error) {
	obj, end, err := readObject(raw, 0)
	if err != nil || end != len(raw) {
		return nil, false, errors.New("pkcs7: invalid original signedAttrs wrapper")
	}
	attrs, ok := obj.(asn1Structured)
	if !ok || !bytes.Equal(attrs.tagBytes, []byte{160}) {
		return nil, false, errors.New("pkcs7: original signedAttrs tag is not [0]")
	}
	var body []byte
	for _, child := range attrs.content {
		switch c := child.(type) {
		case asn1Structured:
			body = append(body, c.original...)
		case asn1Primitive:
			body = append(body, c.original...)
		default:
			return nil, false, errors.New("pkcs7: unknown original signedAttrs child")
		}
	}
	var result bytes.Buffer
	result.WriteByte(49)
	if err = encodeLength(&result, len(body)); err != nil {
		return nil, false, err
	}
	result.Write(body)
	tbs := result.Bytes()
	originalSET := append([]byte(nil), raw...)
	originalSET[0] = 49
	return tbs, !bytes.Equal(originalSET, tbs), nil
}

func unmarshalDetailedAttribute(attrs []attribute, typ asn1.ObjectIdentifier, out any) error {
	var selected *attribute
	for i := range attrs {
		if attrs[i].Type.Equal(typ) {
			if selected != nil {
				return errors.New("pkcs7: duplicate signed attribute")
			}
			selected = &attrs[i]
		}
	}
	if selected == nil {
		return errors.New("pkcs7: required signed attribute absent")
	}
	if selected.Value.Class != 0 || selected.Value.Tag != 17 || !selected.Value.IsCompound {
		return errors.New("pkcs7: signed attribute values must be a SET")
	}
	rest, err := asn1.Unmarshal(selected.Value.Bytes, out)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("pkcs7: signed attribute requires exactly one value")
	}
	return nil
}
