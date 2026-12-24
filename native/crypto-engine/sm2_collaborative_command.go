package main

import (
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"math/big"
)

// Local demonstration orchestrator. Role functions never receive both shares.
// Trace fields describe actual values, not draft ASN.1 wire encodings.
func collaborativeScalarHex(value *big.Int) string {
	return hex.EncodeToString(value.FillBytes(make([]byte, 32)))
}

func handleCollaborativeDemo(req request) (map[string]any, error) {
	if req.ParameterSet != "sm2-consultation" && req.ParameterSet != "mobile-consultation" {
		return nil, errors.New("请选择协同签名配置")
	}
	if req.Purpose != "general" && req.Purpose != "confirmed" && req.Purpose != "blind" {
		return nil, errors.New("不支持的协同签名模式")
	}
	if req.Purpose == "blind" && req.ParameterSet != "mobile-consultation" {
		return nil, errors.New("盲签名仅在移动端与云服务配置中提供")
	}
	if req.Purpose == "confirmed" && !req.MessageConfirmed {
		return nil, errors.New("协作方尚未确认消息")
	}
	message, err := base64.StdEncoding.DecodeString(req.Input)
	if err != nil {
		return nil, errors.New("消息Base64错误")
	}
	identity, err := base64.StdEncoding.DecodeString(req.Identity)
	if err != nil {
		return nil, errors.New("用户标识Base64错误")
	}
	if len(message) > 16*1024*1024 || len(identity) > 8191 {
		return nil, errors.New("消息或用户标识超限")
	}
	readShare := func(encoded string) ([]byte, error) {
		if encoded == "" {
			return coRandom()
		}
		b, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, errors.New("部分私钥Base64错误")
		}
		d, err := coScalar(b)
		if err != nil {
			clear(b)
			return nil, err
		}
		d.SetInt64(0)
		return b, nil
	}
	a, err := readShare(req.UserPrivate)
	if err != nil {
		return nil, err
	}
	defer clear(a)
	b, err := readShare(req.PeerUserPrivate)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	p1, err := coPublic(a)
	if err != nil {
		return nil, err
	}
	p2, err := coPublic(b)
	if err != nil {
		return nil, err
	}
	public, err := coAggregate(a, p2)
	if err != nil {
		return nil, err
	}
	enc := func(a []byte) string { return base64.StdEncoding.EncodeToString(a) }
	trace := []map[string]any{}
	add := func(from, to, step string, fields map[string]any) {
		trace = append(trace, map[string]any{"from": from, "to": to, "step": step, "fields": fields})
	}
	// The mobile draft setup request is parameterless; the main draft may send P1.
	setup := map[string]any{}
	if req.ParameterSet == "sm2-consultation" {
		setup["P1"] = enc(p1)
	}
	add("initiator", "cooperator", "setup", setup)
	add("cooperator", "initiator", "setup-response", map[string]any{"P2": enc(p2)})
	var signature []byte
	if req.Purpose == "blind" {
		add("initiator", "cooperator", "blind-start", map[string]any{})
		peer, q2, err := coBlindStart(b)
		if err != nil {
			return nil, err
		}
		defer peer.Cancel()
		add("cooperator", "initiator", "blind-start-response", map[string]any{"Q2": enc(q2)})
		client, r1, err := coBlindBegin(a, p2, q2, message, identity)
		if err != nil {
			return nil, err
		}
		defer client.Cancel()
		add("initiator", "cooperator", "blind-request", map[string]any{"r1": enc(r1)})
		s2, err := peer.Respond(r1)
		if err != nil {
			return nil, err
		}
		add("cooperator", "initiator", "blind-response", map[string]any{"s2": enc(s2)})
		signature, err = client.Finish(s2)
		if err != nil {
			return nil, err
		}
	} else {
		client, request, err := coBegin(a, p2, message, identity)
		if err != nil {
			return nil, err
		}
		defer client.Cancel()
		fields := map[string]any{"e": enc(request.Hash), "Q1": enc(request.Q1)}
		if req.Purpose == "confirmed" {
			fields["M"] = enc(message)
		}
		var za []byte
		if req.ParameterSet == "mobile-consultation" && req.Purpose == "confirmed" {
			x, y, _ := coPoint(public)
			uid := identity
			if len(uid) == 0 {
				uid = []byte("1234567812345678")
			}
			za, err = sm2.CalculateZA(&ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}, uid)
			if err != nil {
				return nil, err
			}
			delete(fields, "e")
			fields["ZA"] = enc(za)
		}
		add("initiator", "cooperator", "sign", fields)
		var response coSignResponse
		if za != nil {
			h := sm3.New()
			h.Write(za)
			h.Write(message)
			response, err = coRespond(b, coSignRequest{Hash: h.Sum(nil), Q1: request.Q1})
		} else if req.Purpose == "confirmed" {
			response, err = coRespondConfirmed(b, public, message, identity, request, req.MessageConfirmed)
		} else {
			response, err = coRespond(b, request)
		}
		if err != nil {
			return nil, err
		}
		add("cooperator", "initiator", "sign-response", map[string]any{"r": enc(response.R), "s2": enc(response.S2)})
		signature, err = client.Finish(response)
		if err != nil {
			return nil, err
		}
	}
	var components struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(signature, &components); err != nil || len(rest) != 0 || components.R == nil || components.S == nil {
		return nil, errors.New("签名结果编码错误")
	}
	return map[string]any{"profile": req.ParameterSet, "mode": req.Purpose, "publicKey": enc(public), "signature": enc(signature), "signatureRHex": collaborativeScalarHex(components.R), "signatureSHex": collaborativeScalarHex(components.S), "verified": true, "trace": trace, "encoding": "Base64 field values; trace is not ASN.1 wire data", "execution": "local two-role demonstration"}, nil
}
