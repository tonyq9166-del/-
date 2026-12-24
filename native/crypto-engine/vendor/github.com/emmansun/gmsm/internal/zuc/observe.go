package zuc

import (
	"encoding/binary"
	"fmt"
	"github.com/emmansun/gmsm/observer"
)

func snapshot(s *zucState32) []byte {
	out := make([]byte, 22*4)
	for i, v := range s.lfsr {
		binary.BigEndian.PutUint32(out[i*4:], v)
	}
	for i, v := range []uint32{s.r1, s.r2, s.x0, s.x1, s.x2, s.x3} {
		binary.BigEndian.PutUint32(out[(16+i)*4:], v)
	}
	return out
}
func traceWords(w ...uint32) []byte {
	b := make([]byte, len(w)*4)
	for i, v := range w {
		binary.BigEndian.PutUint32(b[i*4:], v)
	}
	return b
}
func (s *zucState32) observedRound(o observer.Observer, phase string, index int, initialize bool) uint32 {
	var before []byte
	if o != nil {
		before = snapshot(s)
	}
	s.bitReorganization()
	w := s.f32WithObserver(o)
	var z uint32
	if initialize {
		s.enterInitMode(w >> 1)
	} else {
		z = w ^ s.x3
		s.enterWorkMode()
	}
	if o != nil {
		observer.Emit(o, observer.Step{Title: fmt.Sprintf("ZUC %s第 %d 轮", phase, index+1), Formula: "X0=(S15[30:15]||S14[15:0]); X1=(S11[15:0]||S9[30:15]); X2=(S7[15:0]||S5[30:15]); X3=(S2[15:0]||S0[30:15]); v=(2^15·S15+2^17·S13+2^21·S10+2^20·S4+257·S0+u) mod(2^31−1)", Principle: "输入和输出依次为16个31位LFSR字、R1/R2/X0/X1/X2/X3（大端32位数值）。初始化u=W>>1；工作u=0，Z=W XOR X3；丢弃轮的Z不用于输出。所有值来自本次实际状态。", Values: []observer.Value{observer.Bytes("运算前状态", before), observer.Bytes("W / u / Z", traceWords(w, func() uint32 {
			if initialize {
				return w >> 1
			}
			return 0
		}(), z)), observer.Bytes("实际更新后状态", snapshot(s))}})
	}
	return z
}
func NewCipherWithObserver(key, iv []byte, o observer.Observer) (*eea, error) {
	s, err := newZUCStateWithObserver(key, iv, o)
	if err != nil {
		return nil, err
	}
	c := new(eea)
	c.zucState32 = *s
	c.states = append(c.states, s)
	c.observer = o
	return c, nil
}
func (c *eea) generateObserved(out []byte) {
	if c.observer == nil || c.observedWords >= 32 {
		genKeyStreamRev32(out, &c.zucState32)
		return
	}
	for len(out) >= 4 && c.observedWords < 32 {
		z := c.observedRound(c.observer, "实际密钥流", c.observedWords, false)
		binary.BigEndian.PutUint32(out, z)
		out = out[4:]
		c.observedWords++
	}
	if len(out) > 0 {
		genKeyStreamRev32(out, &c.zucState32)
	}
}
