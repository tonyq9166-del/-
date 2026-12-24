// Copyright 2026 Offline Crypto Toolbox contributors.
// Thin controlled compatibility adapter for the unchanged gmsm v0.43.0 RC2.
package pkcs

import (
	"crypto/cipher"
	"fmt"
	"github.com/emmansun/gmsm/pkcs/internal/rc2"
)

// NewCMSRC2Cipher exposes the already-vendored RC2 primitive to the bounded PDF
// CMS reader. It adds no algorithm and changes no upstream implementation.
func NewCMSRC2Cipher(key []byte, effectiveBits int) (cipher.Block, error) {
	if len(key) < 1 || len(key) > 16 || effectiveBits < 1 || effectiveBits > 128 {
		return nil, fmt.Errorf("PDF CMS RC2 supports 1..16 key bytes and 1..128 effective bits")
	}
	return rc2.NewCipherWithEffectiveKeyBits(key, effectiveBits)
}
