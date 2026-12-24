package zuc

import (
	"github.com/emmansun/gmsm/cipher"
	"github.com/emmansun/gmsm/internal/zuc"
	"github.com/emmansun/gmsm/observer"
)

// NewCipherWithObserver computes the same cipher, observing initialization and
// the first 32 real generated words. Later words retain the ordinary fast path.
func NewCipherWithObserver(key, iv []byte, o observer.Observer) (cipher.SeekableStream, error) {
	return zuc.NewCipherWithObserver(key, iv, o)
}

func NewHashWithObserver(key, iv []byte, o observer.Observer) (EIA, error) {
	return zuc.NewHashWithObserver(key, iv, o)
}
func NewHash256WithObserver(key, iv []byte, tagSize int, o observer.Observer) (EIA, error) {
	return zuc.NewHash256WithObserver(key, iv, tagSize, o)
}
