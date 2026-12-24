package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"github.com/emmansun/gmsm/observer"
)

func observeSM2AuthAEAD(o observer.Observer, title string, key, nonce, aad, plain, ciphertext, tag []byte, status string) {
	if o == nil {
		return
	}
	observer.Emit(o, observer.Step{Title: title, Formula: "AAD=DER(SET OF authenticatedAttrs); (C,T)=SM4-AEAD(CEK,nonce,M,AAD)", Principle: "记录本次原执行的CEK、Nonce、精确DER受保护属性、完整结果与验证状态；认证失败不发布候选。", Values: []observer.Value{observer.Bytes("实际CEK", key), observer.Bytes("实际Nonce", nonce), observer.Bytes("实际受保护AAD DER", aad), observer.Bytes("实际M", plain), observer.Bytes("实际C", ciphertext), observer.Bytes("实际T", tag), observer.Text("实际完成状态", status)}})
}

func observedSM2AgreementResult(o observer.Observer, ra, rb *ecdsa.PublicKey, sa, sb, ka, kb []byte) map[string]any {
	result := map[string]any{"key": encoded(ka), "confirmed": true}
	if o == nil {
		return result
	}
	raBytes := elliptic.Marshal(ra.Curve, ra.X, ra.Y)
	rbBytes := elliptic.Marshal(rb.Curve, rb.X, rb.Y)
	observer.Emit(o, observer.Step{Title: "SM2实际双方协商确认", Formula: "KA=KB; S_A/S_B各经真实Confirm检查", Principle: "这些临时点、确认值和密钥来自刚完成的原协商；不重新创建双方或调用第二轮。", Values: []observer.Value{observer.Bytes("实际RA", raBytes), observer.Bytes("实际RB", rbBytes), observer.Bytes("实际S_A", sa), observer.Bytes("实际S_B", sb), observer.Bytes("实际K_A", ka), observer.Bytes("实际K_B", kb), observer.Text("双方确认", "true")}})
	result["initiatorTemporary"], result["responderTemporary"], result["initiatorConfirmation"], result["responderConfirmation"] = encoded(raBytes), encoded(rbBytes), encoded(sa), encoded(sb)
	return result
}
