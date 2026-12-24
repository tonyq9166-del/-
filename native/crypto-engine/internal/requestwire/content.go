package requestwire

import (
	"bytes"
	"errors"
)

// ValidateContentSelection uses nil for absent embedded content and a non-nil
// zero-length slice for a present empty OCTET STRING. It does not perform any
// signature verification; callers must still use the real cryptographic engine.
func ValidateContentSelection(embedded []byte, detached bool, input string, provided bool) error {
	if !detached {
		if embedded == nil {
			return errors.New("签名容器未内嵌原文；请选择 Detach 并提供外部原文，不能将缺失内容当作零字节")
		}
		return nil
	}
	external, err := Message(input, provided, "Detach 原文")
	if err != nil {
		return err
	}
	if embedded != nil && !bytes.Equal(embedded, external) {
		return errors.New("提供的外部原文与容器内嵌内容不一致，未覆盖容器原文")
	}
	return nil
}
