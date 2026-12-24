package main

import (
	"crypto/cipher"
	"encoding/base64"
	"fmt"

	gmcipher "github.com/emmansun/gmsm/cipher"
	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/zuc"
)

func handleZUCAuthenticated(req request) (map[string]any, error) {
	values := make([][]byte, 6)
	for i, field := range []struct{ value, label string }{
		{req.Key, "工作密钥"}, {req.HashKey, "杂凑密钥 H"}, {req.TagKey, "第二工作密钥 K2"},
		{req.IV, "IV"}, {req.Input, "输入数据"}, {req.AAD, "附加鉴别数据"},
	} {
		// Empty plaintext/AAD are valid; mode-specific key requirements are
		// checked by the core. Strict rejects non-zero padding bits.
		decoded, err := base64.StdEncoding.Strict().DecodeString(field.value)
		if err != nil {
			return nil, fmt.Errorf("%s 不是有效 Base64", field.label)
		}
		values[i] = decoded
	}
	output, err := zucAuthenticated(req.Purpose, values[0], values[1], values[2], values[3], values[4], values[5], req.TagSize, req.Command == "zucAuthOpen", req.observer)
	if err != nil {
		return nil, err
	}
	return map[string]any{"output": encoded(output)}, nil
}

// zucAuthenticated implements the byte-aligned ZUC-128 profile of GM/T
// 0001.4-2024. Every operation creates a fresh stream. input for opening is
// ciphertext || tag; authentication failure never returns plaintext.
func zucAuthenticated(mode string, key, hashKey, tagKey, iv, input, aad []byte, tagSize int, opening bool, observations ...observer.Observer) ([]byte, error) {
	var observe observer.Observer
	if len(observations) > 0 {
		observe = observations[0]
	}
	if mode != "GXM" && mode != "MUR" {
		return nil, fmt.Errorf("ZUC 鉴别加密模式必须为 GXM 或 MUR")
	}
	if len(key) != 16 || len(hashKey) != 16 || len(iv) != 16 {
		return nil, fmt.Errorf("ZUC-128 工作密钥、杂凑密钥 H 和 IV 必须各为 16 字节")
	}
	if tagSize < 8 || tagSize > 16 {
		return nil, fmt.Errorf("鉴别标签长度必须为 8 至 16 字节")
	}
	if mode == "GXM" {
		if len(tagKey) != 0 {
			return nil, fmt.Errorf("GXM 不使用第二工作密钥 K2")
		}
		stream, err := zuc.NewCipherWithObserver(key, iv, observe)
		if err != nil {
			return nil, err
		}
		g, err := gmcipher.NewGXMWithTagSize(stream, hashKey, tagSize)
		if err != nil {
			return nil, err
		}
		// Clause 6: tau' = 32 * ceil(tau / 32). The pinned upstream
		// constructor consumes tau bits, so discard the rest of that word
		// before it uses the same stream for the message (Z1).
		var discard [3]byte
		padding := (4 - tagSize%4) % 4
		stream.XORKeyStream(discard[:padding], discard[:padding])
		if opening {
			return g.Open(nil, input, aad)
		}
		return g.Seal(nil, input, aad), nil
	}
	if len(tagKey) != 16 {
		return nil, fmt.Errorf("MUR 第二工作密钥 K2 必须为 16 字节")
	}
	g, err := gmcipher.NewMURWithTagSize(func(k, v []byte) (cipher.Stream, error) {
		return zuc.NewCipherWithObserver(k, v, observe)
	}, hashKey, tagSize)
	if err != nil {
		return nil, err
	}
	if opening {
		return g.Open(iv, key, tagKey, nil, input, aad)
	}
	return g.Seal(iv, key, tagKey, nil, input, aad)
}
