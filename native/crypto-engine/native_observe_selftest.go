package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/zuc"
	observed "offline-crypto-tool/crypto-engine/internal/observedmlkem"
)

// These are public known answers, not a claim of certification or an external
// device test. Both normal and observable native paths are separately exercised.
func selfTestNativeObservers() error {
	noop := func(observer.Step) {}
	c, e := zuc.NewCipherWithObserver(make([]byte, 16), make([]byte, 16), noop)
	if e != nil {
		return e
	}
	out := make([]byte, 8)
	c.XORKeyStream(out, out)
	if hex.EncodeToString(out) != "27bede74018082da" {
		return fmt.Errorf("ZUC实际内部观察路径已知向量自检失败")
	}
	seed, _ := hex.DecodeString("E582B7D75E6C80B05AE392A1FC9F7153B12390FD99930368CC67A768BAEBC8A01CDACB8740C0B87C4A379575F187B367CBFA3B300BF591B109F79816E9CBE8F0")
	key, e := observed.NewDecapsulationKey768WithObserver(seed, noop)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(key.EncapsulationKey().Bytes())
	if fmt.Sprintf("%X", sum) != "4158F6AFB5E516C99F1DA07DA8C651348422B17C1F4E9A08AD73FB1F91249B3E" {
		return fmt.Errorf("ML-KEM实际内部观察路径NIST已知向量自检失败")
	}
	return nil
}
