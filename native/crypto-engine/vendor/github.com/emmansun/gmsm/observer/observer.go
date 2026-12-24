// Copyright 2026 Offline Crypto Toolbox contributors.
// Controlled observation extension; upstream algorithm licenses remain intact.
// Package observer defines request-local, read-only observations. It does not
// compute cryptography or retain global callbacks.
package observer

import "encoding/hex"

type Value struct {
	Label      string `json:"label"`
	Hex        string `json:"hex,omitempty"`
	Text       string `json:"text,omitempty"`
	ByteLength int    `json:"bytes,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
}
type Step struct {
	Title     string  `json:"title"`
	Formula   string  `json:"formula"`
	Principle string  `json:"principle"`
	Values    []Value `json:"values"`
}
type Observer func(Step)

// Bytes converts an owned, bounded snapshot before the callback can run.
func Bytes(label string, b []byte) Value {
	size := len(b)
	if size == 0 {
		return Value{Label: label, Text: "（0字节）"}
	}
	if len(b) > 65536 {
		b = b[:65536]
	}
	return Value{Label: label, Hex: hex.EncodeToString(b), ByteLength: size, Truncated: size > len(b)}
}
func Text(label, text string) Value { return Value{Label: label, Text: text} }
func Emit(o Observer, s Step) {
	if o == nil {
		return
	}
	defer func() { _ = recover() }()
	s.Values = append([]Value(nil), s.Values...)
	o(s)
}
