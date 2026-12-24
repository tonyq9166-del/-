// Request-local observations of actual ML-DSA operations. Upstream algorithms
// and encodings remain unchanged; no callback or key state is global.
package mldsa

import (
	"encoding/binary"
	"fmt"
	"github.com/emmansun/gmsm/observer"
)

func polyValue(label string, p []fieldElement) observer.Value {
	b := make([]byte, len(p)*4)
	for i, v := range p {
		binary.BigEndian.PutUint32(b[4*i:], uint32(v))
	}
	return observer.Bytes(label, b)
}
func fmtTraceInt(value int) string { return fmt.Sprint(value) }
func observePoly(o observer.Observer, title, formula string, p []fieldElement) {
	if o == nil {
		return
	}
	observer.Emit(o, observer.Step{Title: title, Formula: formula, Principle: "本次实际256系数多项式，按系数顺序以大端32位模q余数记录；q=8380417。不是公私钥/签名的压缩编码，不重跑计算。", Values: []observer.Value{polyValue("实际系数", p)}})
}
func observeAttempt(o observer.Observer, attempt int, reason string, value, limit int) {
	if o == nil || attempt >= 2 {
		return
	}
	decision := "通过此项检查"
	if value >= limit {
		decision = "拒绝本候选并重新采样"
	}
	observer.Emit(o, observer.Step{Title: fmt.Sprintf("ML-DSA 实际第%d次候选：%s", attempt+1, reason), Formula: "value ≥ limit 时拒绝并递增κ重新采样；value < limit 时继续后续检查", Principle: "只记录本次签名实际前两次候选及实际判定；没有拒绝则不虚构重试。完整运行仍执行到实际接受。", Values: []observer.Value{observer.Text("实际值", fmt.Sprint(value)), observer.Text("拒绝边界", fmt.Sprint(limit)), observer.Text("本次判定", decision)}})
}
func nttAssignObserved(dst *nttElement, src *ringElement, o observer.Observer, title string) {
	if o == nil {
		nttAssign(dst, src)
		return
	}
	*(*ringElement)(dst) = *src
	internalNTTObserved((*ringElement)(dst), o, title)
}
func internalNTTObserved(f *ringElement, o observer.Observer, title string) {
	if o == nil {
		internalNTT(f)
		return
	}
	observePoly(o, title+" 输入", "NTT(a)：ζ_k=1753^BitRev8(k) mod q；实现乘法使用Montgomery常数", f[:])
	k := 1
	for length := 128; length >= 1; length /= 2 {
		for start := 0; start < n; start += 2 * length {
			zeta := zetasMontgomery[k]
			k++
			for j := start; j < start+length; j++ {
				t := fieldMul(zeta, f[j+length])
				f[j+length] = fieldSub(f[j], t)
				f[j] = fieldAdd(f[j], t)
			}
		}
		observePoly(o, fmt.Sprintf("%s 实际蝶形层 length=%d", title, length), "t=ζ·b modq；(a,b)←(a+t,a−t) modq", f[:])
	}
}
func internalInverseNTTObserved(f *nttElement, o observer.Observer, title string) {
	if o == nil {
		internalInverseNTT(f)
		return
	}
	k := 255
	for length := 1; length < n; length *= 2 {
		for start := 0; start < n; start += 2 * length {
			zeta := q - zetasMontgomery[k]
			k--
			for j := start; j < start+length; j++ {
				a := f[j]
				f[j] = fieldAdd(a, f[j+length])
				f[j+length] = fieldMulSub(zeta, a, f[j+length])
			}
		}
		observePoly(o, fmt.Sprintf("%s 实际逆蝶形层 length=%d", title, length), "(a,b)←(a+b,−ζ·(a−b)) modq", f[:])
	}
	for i := range f {
		f[i] = fieldMul(f[i], 41978)
	}
	observePoly(o, title+" 实际缩放结果", "a_i←a_i·256⁻¹（与实现Montgomery因子合并常数41978） modq", f[:])
}
