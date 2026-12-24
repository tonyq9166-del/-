package main

import "fmt"

// validateZUCParameters freezes the ordinary ZUC command profiles supported by
// pinned gmsm v0.43.0. It validates parameters, not cryptographic results, and
// never changes the key, IV or requested tag length. GXM/MUR are not handled here.
func validateZUCParameters(command string, key, iv []byte, tagSize int) error {
	if command != "zucCrypt" && command != "zucMac" {
		return fmt.Errorf("普通 ZUC 参数校验不支持命令 %q", command)
	}
	switch len(key) {
	case 16:
		if len(iv) != 16 {
			return fmt.Errorf("ZUC-128 IV 必须为 16 字节，当前为 %d 字节", len(iv))
		}
	case 32:
		// The native API accepts the packed 184-bit IV, not a silently
		// truncated/padded or unpacked representation.
		if len(iv) != 23 {
			return fmt.Errorf("ZUC-256 IV 必须为 23 字节，当前为 %d 字节", len(iv))
		}
	default:
		return fmt.Errorf("ZUC 密钥必须为 16 字节（ZUC-128）或 32 字节（ZUC-256），当前为 %d 字节", len(key))
	}
	if command == "zucCrypt" {
		return nil
	}
	if len(key) == 16 {
		// Zero retains the existing omitted/default setting. Any explicit
		// setting must describe the four bytes that NewHash actually returns.
		if tagSize != 0 && tagSize != 4 {
			return fmt.Errorf("ZUC-128 MAC 标签长度固定为 4 字节，不能使用 %d 字节", tagSize)
		}
	} else if tagSize != 0 && tagSize != 4 && tagSize != 8 && tagSize != 16 {
		// Zero retains the existing ZUC-256 default of 16 bytes.
		return fmt.Errorf("ZUC-256 MAC 标签长度必须为 4、8 或 16 字节，当前为 %d 字节", tagSize)
	}
	return nil
}
