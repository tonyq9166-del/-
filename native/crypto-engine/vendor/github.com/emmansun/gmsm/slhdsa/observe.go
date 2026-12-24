// Request-local read-only snapshots of actual FIPS 205 work. Sampling bounds
// display volume only; the complete original signature algorithms still run.
package slhdsa

import (
	"fmt"
	"github.com/emmansun/gmsm/observer"
	"io"
)

// WithObserver binds this fresh, unshared key before use. It does not generate
// another key or copy an already-used hash/lock state.
func (pk *PublicKey) WithObserver(o observer.Observer) *PublicKey {
	pk.observer = o
	pk.observedNodes = 0
	return pk
}
func (sk *PrivateKey) WithObserver(o observer.Observer) *PrivateKey {
	sk.PublicKey.WithObserver(o)
	return sk
}
func (p *params) GenerateKeyWithObserver(random io.Reader, o observer.Observer) (*PrivateKey, error) {
	seed := make([]byte, 3*p.n)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, err
	}
	return generateKeyInternalObserved(seed[:p.n], seed[p.n:2*p.n], seed[2*p.n:], p, o)
}
func (pk *PublicKey) observe(title, formula, principle string, values ...observer.Value) {
	if pk.observer == nil {
		return
	}
	observer.Emit(pk.observer, observer.Step{Title: title, Formula: formula, Principle: principle, Values: values})
}
func fmtTraceUint(value uint64) string { return fmt.Sprint(value) }
func (pk *PublicKey) observeNodeBefore(address adrsOperations, left, right []byte) []observer.Value {
	if pk.observer == nil || pk.observedNodes >= 8 {
		return nil
	}
	pk.observedNodes++
	return []observer.Value{observer.Bytes("ADRS", address.bytes()), observer.Bytes("左子节点", left[:pk.params.n]), observer.Bytes("右子节点", right[:pk.params.n])}
}
func (pk *PublicKey) observeNodeAfter(title string, values []observer.Value, out []byte) {
	if values == nil {
		return
	}
	values = append(values, observer.Bytes("实际父节点", out[:pk.params.n]))
	pk.observe(fmt.Sprintf("SLH-DSA 实际%s（节点采样%d/8）", title, pk.observedNodes), "parent=H(PK.seed,ADRS,left||right)", "值在实际哈希前后即时复制；只展示本次前8个节点，完整树计算继续执行。SHA2使用对应SHA256/512的标准零前缀块与压缩地址，SHAKE使用SHAKE256；地址区分树、层和节点。", values...)
}
