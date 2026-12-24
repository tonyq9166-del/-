package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/smx509"
)

type sm2AgreementInfo2026 struct {
	Version     int
	Temporary   asn1.BitString
	Certificate asn1.RawValue
	Identity    []byte
}
type sm9AgreementInfo2026 struct {
	Version   int
	Temporary asn1.BitString
	Initiator []byte
	Responder []byte
	HID       asn1.RawValue `asn1:"optional"`
}

func makeSM2AgreementInfo2026(temp []byte, cert *smx509.Certificate, uid []byte) ([]byte, error) {
	if cert == nil {
		return nil, fmt.Errorf("密钥协商信息缺少用户证书")
	}
	if _, e := sm2.ParseUncompressedPublicKey(temp); e != nil {
		return nil, fmt.Errorf("SM2临时公钥错误: %w", e)
	}
	return wrapContentInfo2026(containerOID2026("SM2", 6), sm2AgreementInfo2026{Version: 1, Temporary: asn1.BitString{Bytes: temp, BitLength: len(temp) * 8}, Certificate: asn1.RawValue{FullBytes: cert.Raw}, Identity: uid})
}
func makeSM9AgreementInfo2026(temp, ida, idb []byte, hid byte) ([]byte, error) {
	if _, e := sm9.UnmarshalEncryptMasterPublicKeyRaw(temp); e != nil {
		return nil, fmt.Errorf("SM9临时点错误: %w", e)
	}
	var encodedHID asn1.RawValue
	if hid != 3 {
		encodedHID = asn1.RawValue{Tag: 4, Bytes: []byte{hid}}
	}
	return wrapContentInfo2026(containerOID2026("SM9", 6), sm9AgreementInfo2026{Version: 2, Temporary: asn1.BitString{Bytes: temp, BitLength: len(temp) * 8}, Initiator: ida, Responder: idb, HID: encodedHID})
}

func inspectAgreementInfo2026(family string, der []byte) (map[string]any, error) {
	inner, e := openContentInfo2026(der, containerOID2026(family, 6))
	if e != nil {
		return nil, e
	}
	result := map[string]any{"format": containerFormat2026(family, "KeyAgreementInfo"), "structureChecked": true, "confirmed": false, "trustChecked": false, "normativeEncoding": true}
	if family == "SM2" {
		var body sm2AgreementInfo2026
		if e = strictDER2026(inner, &body, "SM2 KeyAgreementInfo"); e != nil {
			return nil, e
		}
		if body.Version != 1 || body.Temporary.BitLength != 520 || len(body.Temporary.Bytes) != 65 || body.Temporary.Bytes[0] != 4 {
			return nil, fmt.Errorf("SM2协商容器版本或临时公钥长度错误")
		}
		if _, e = sm2.ParseUncompressedPublicKey(body.Temporary.Bytes); e != nil {
			return nil, e
		}
		certDER := body.Certificate.FullBytes
		if body.Certificate.Class == 2 && body.Certificate.Tag == 0 && body.Certificate.IsCompound {
			// A.6 uses an implicit [0] Certificate even though the normative
			// type in section 13 is Certificate. Accept only on input and
			// expose the exact compatibility boundary to the caller.
			certDER, e = asn1.Marshal(asn1.RawValue{Tag: 16, IsCompound: true, Bytes: body.Certificate.Bytes})
			if e != nil {
				return nil, e
			}
			result["normativeEncoding"], result["compatibility"] = false, "GB/T35275-2026-A.6-implicit-certificate"
		} else if body.Certificate.Class != 0 || body.Certificate.Tag != 16 {
			return nil, fmt.Errorf("SM2协商容器用户证书类型错误")
		}
		cert, e := smx509.ParseCertificate(certDER)
		if e != nil {
			return nil, e
		}
		if !sm2.IsSM2PublicKey(cert.PublicKey) {
			return nil, fmt.Errorf("协商用户证书不是SM2公钥")
		}
		result["version"], result["tempPublic"], result["identity"], result["certificate"] = 1, encoded(body.Temporary.Bytes), encoded(body.Identity), encoded(cert.Raw)
		return result, nil
	}
	var body sm9AgreementInfo2026
	if e = strictDER2026(inner, &body, "SM9 KeyAgreementInfo"); e != nil {
		return nil, e
	}
	if body.Version != 2 || body.Temporary.BitLength != 520 || len(body.Temporary.Bytes) != 65 || body.Temporary.Bytes[0] != 4 {
		return nil, fmt.Errorf("SM9协商容器版本或临时点长度错误")
	}
	if _, e = sm9.UnmarshalEncryptMasterPublicKeyRaw(body.Temporary.Bytes); e != nil {
		return nil, e
	}
	ids := make([][]byte, 2)
	for i, derID := range [][]byte{body.Initiator, body.Responder} {
		var id asn1.RawValue
		if e = strictDER2026(derID, &id, "SM9协商Identifier"); e != nil {
			return nil, e
		}
		ids[i], e = sm9IdentifierData2026(id)
		if e != nil {
			return nil, e
		}
	}
	hid := []byte{3}
	if len(body.HID.FullBytes) > 0 {
		if body.HID.Class == 0 && body.HID.Tag == 4 && !body.HID.IsCompound && len(body.HID.Bytes) == 1 {
			hid = append([]byte{}, body.HID.Bytes...)
		} else if bytes.Equal(body.HID.FullBytes, []byte{2, 1, 3}) {
			// B.5 prints INTEGER 3, while section 12 specifies OCTET STRING.
			result["normativeEncoding"], result["compatibility"] = false, "GB/T47471-2026-B.5-integer-hid"
		} else {
			return nil, fmt.Errorf("SM9协商hid应为1字节OCTET STRING")
		}
	}
	result["version"], result["tempPublic"], result["identity"], result["peerIdentity"], result["identityDER"], result["peerIdentityDER"], result["hid"] = 2, encoded(body.Temporary.Bytes), encoded(ids[0]), encoded(ids[1]), encoded(body.Initiator), encoded(body.Responder), encoded(hid)
	return result, nil
}

func handleAgreementInfo2026(req request) (map[string]any, error) {
	if req.Purpose == "agreement-inspect" {
		der, e := decode(req.Input, "KeyAgreementInfo")
		if e != nil {
			return nil, e
		}
		return inspectAgreementInfo2026(req.ParameterSet, der)
	}
	if req.Length < 1 || req.Length > 4096 {
		return nil, fmt.Errorf("协商密钥长度必须为1-4096字节")
	}
	ida, e := decode(req.Identity, "发起方标识")
	if e != nil {
		return nil, e
	}
	idb, e := decode(req.PeerIdentity, "响应方标识")
	if e != nil {
		return nil, e
	}
	var ra, rb, ka, kb, sa, sb, infoA, infoB []byte
	if req.ParameterSet == "SM2" {
		a, e := containerSM2Private2026(req.UserPrivate, "SM2发起方私钥")
		if e != nil {
			return nil, e
		}
		b, e := containerSM2Private2026(req.PeerUserPrivate, "SM2响应方私钥")
		if e != nil {
			return nil, e
		}
		certA, e := containerCertificate2026(req.Certificate, "发起方证书")
		if e != nil {
			return nil, e
		}
		certB, e := containerCertificate2026(req.PeerCertificate, "响应方证书")
		if e != nil {
			return nil, e
		}
		if _, e = cmsSigningDigest(certA, a); e != nil {
			return nil, e
		}
		if _, e = cmsSigningDigest(certB, b); e != nil {
			return nil, e
		}
		a, b = a.WithObserver(req.observer), b.WithObserver(req.observer)
		initiator, e := sm2.NewKeyExchange(a, &b.PublicKey, ida, idb, req.Length, true)
		if e != nil {
			return nil, e
		}
		defer initiator.Destroy()
		responder, e := sm2.NewKeyExchange(b, &a.PublicKey, idb, ida, req.Length, true)
		if e != nil {
			return nil, e
		}
		defer responder.Destroy()
		rA, e := initiator.InitKeyExchange(rand.Reader)
		if e != nil {
			return nil, e
		}
		rB, confirmB, e := responder.RepondKeyExchange(rand.Reader, rA)
		if e != nil {
			return nil, e
		}
		ka, sa, e = initiator.ConfirmResponder(rB, confirmB)
		if e != nil {
			return nil, e
		}
		kb, e = responder.ConfirmInitiator(sa)
		if e != nil {
			return nil, e
		}
		sb = confirmB
		ra = elliptic.Marshal(rA.Curve, rA.X, rA.Y)
		rb = elliptic.Marshal(rB.Curve, rB.X, rB.Y)
		infoA, e = makeSM2AgreementInfo2026(ra, certA, ida)
		if e != nil {
			return nil, e
		}
		infoB, e = makeSM2AgreementInfo2026(rb, certB, idb)
		if e != nil {
			return nil, e
		}
	} else {
		aDER, e := decode(req.UserPrivate, "SM9发起方私钥")
		if e != nil {
			return nil, e
		}
		bDER, e := decode(req.PeerUserPrivate, "SM9响应方私钥")
		if e != nil {
			return nil, e
		}
		a, e := observedUnmarshalEncryptPrivateKeyASN1(aDER, req.observer)
		if e != nil {
			return nil, e
		}
		b, e := observedUnmarshalEncryptPrivateKeyASN1(bDER, req.observer)
		if e != nil {
			return nil, e
		}
		masterDER, e := decode(req.MasterPublic, "SM9加密主公钥")
		if e != nil {
			return nil, e
		}
		master, e := observedUnmarshalEncryptMasterPublicKeyASN1(masterDER, req.observer)
		if e != nil {
			return nil, e
		}
		a.SetMasterPublic(master)
		b.SetMasterPublic(master)
		initiator := a.NewKeyExchange(ida, idb, req.Length, true)
		defer initiator.Destroy()
		responder := b.NewKeyExchange(idb, ida, req.Length, true)
		defer responder.Destroy()
		// SM9 agreement uses hid 0x02. The wire DEFAULT in 47471 is 0x03,
		// therefore actual agreement containers explicitly carry OCTET 02.
		ra, e = initiator.InitKeyExchange(rand.Reader, 2)
		if e != nil {
			return nil, e
		}
		rb, sb, e = responder.RespondKeyExchange(rand.Reader, 2, ra)
		if e != nil {
			return nil, e
		}
		ka, sa, e = initiator.ConfirmResponder(rb, sb)
		if e != nil {
			return nil, e
		}
		kb, e = responder.ConfirmInitiator(sa)
		if e != nil {
			return nil, e
		}
		now := time.Now()
		idADER, e := defaultSM9Identifier2026(ida, now)
		if e != nil {
			return nil, e
		}
		idBDER, e := defaultSM9Identifier2026(idb, now)
		if e != nil {
			return nil, e
		}
		infoA, e = makeSM9AgreementInfo2026(ra, idADER, idBDER, 2)
		if e != nil {
			return nil, e
		}
		infoB, e = makeSM9AgreementInfo2026(rb, idADER, idBDER, 2)
		if e != nil {
			return nil, e
		}
	}
	defer clear(ka)
	defer clear(kb)
	if !bytes.Equal(ka, kb) {
		return nil, fmt.Errorf("双方协商密钥不一致，未输出密钥")
	}
	// Check both *actual* exchange containers before exposing the confirmed
	// result. Merely parsing an imported container never sets confirmed=true.
	if _, e = inspectAgreementInfo2026(req.ParameterSet, infoA); e != nil {
		return nil, e
	}
	if _, e = inspectAgreementInfo2026(req.ParameterSet, infoB); e != nil {
		return nil, e
	}
	observer.Emit(req.observer, observer.Step{Title: "双方实际确认与协商信息编码", Formula: "KA=KB且双方确认摘要通过；KeyAgreementInfo携带本次RA/RB与真实身份材料", Principle: "本次调用了原生标准密钥协商并完成双方确认；导入结构检查不冒充协商成功，也不宣称证书/标识可信。", Values: []observer.Value{observer.Bytes("实际RA", ra), observer.Bytes("实际RB", rb), observer.Bytes("实际确认A", sa), observer.Bytes("实际确认B", sb), observer.Bytes("实际协商密钥", ka)}})
	return map[string]any{"key": encoded(ka), "confirmed": true, "trustChecked": false, "format": containerFormat2026(req.ParameterSet, "KeyAgreementInfo"), "initiatorInfo": encoded(infoA), "responderInfo": encoded(infoB), "tempPublicA": encoded(ra), "tempPublicB": encoded(rb), "confirmationA": encoded(sa), "confirmationB": encoded(sb)}, nil
}
