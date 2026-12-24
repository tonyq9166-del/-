// Package requestwire implements the shared JSON/byte boundary only. It does
// not implement cryptography and does not infer that absent data is empty data.
package requestwire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

const MaxRequestBytes = 64 * 1024 * 1024

// ReadOne requires EOF after one object, so a second JSON request or trailing
// garbage cannot be silently ignored. max also bounds whitespace and strings.
func ReadOne(r io.Reader, max int64) ([]byte, error) {
	if max < 1 || max > MaxRequestBytes {
		return nil, errors.New("请求大小限制无效")
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("密码引擎请求超过大小限制")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("请求必须使用有效 UTF-8")
	}
	if !json.Valid(data) {
		return nil, errors.New("需要一个完整的 JSON 请求，不能追加其他内容")
	}
	return data, nil
}

// DecodeObject derives the exact field names/types from the destination's JSON
// tags rather than maintaining another command/field registry. destination must
// be a pointer to a flat struct; callers use an alias to avoid Unmarshal recursion.
// It returns field presence independently of values and never partially assigns.
func DecodeObject(data []byte, destination any) (map[string]bool, error) {
	if !utf8.Valid(data) || len(data) > MaxRequestBytes {
		return nil, errors.New("请求编码无效或超过大小限制")
	}
	v := reflect.ValueOf(destination)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil, errors.New("请求目标类型无效")
	}
	t := v.Elem().Type()
	fields := make(map[string]reflect.Kind)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fields[name] = f.Type.Kind()
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("请求必须是 JSON 对象")
	}
	present := make(map[string]bool)
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return nil, err
		}
		name, ok := token.(string)
		if !ok {
			return nil, errors.New("请求字段名无效")
		}
		if present[name] {
			return nil, fmt.Errorf("请求字段重复：%s", name)
		}
		kind, ok := fields[name]
		if !ok {
			return nil, fmt.Errorf("不支持的请求字段：%s", name)
		}
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil {
			return nil, err
		}
		raw = bytes.TrimSpace(raw)
		if bytes.Equal(raw, []byte("null")) {
			return nil, fmt.Errorf("字段 %s 不接受 null", name)
		}
		switch kind {
		case reflect.String:
			var s string
			if err = json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("字段 %s 必须是字符串", name)
			}
			// encoding/json replaces unpaired UTF-16 surrogates. Reject that silent
			// change while allowing a literal or explicitly escaped replacement char.
			if !validJSONSurrogates(raw) {
				return nil, fmt.Errorf("字段 %s 含未配对的 Unicode 代理项", name)
			}
		case reflect.Bool:
			if !bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false")) {
				return nil, fmt.Errorf("字段 %s 必须是布尔值", name)
			}
		case reflect.Int:
			var n int
			if err = json.Unmarshal(raw, &n); err != nil {
				return nil, fmt.Errorf("字段 %s 必须是整数", name)
			}
		default:
			return nil, fmt.Errorf("字段 %s 不是支持的基本请求类型", name)
		}
		present[name] = true
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') {
		return nil, errors.New("JSON 对象未结束")
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("请求后存在额外内容")
	}
	next := reflect.New(t)
	if err = json.Unmarshal(data, next.Interface()); err != nil {
		return nil, err
	}
	v.Elem().Set(next.Elem())
	return present, nil
}

func validJSONSurrogates(raw []byte) bool {
	hex4 := func(s []byte) int {
		n := 0
		for _, b := range s {
			n *= 16
			switch {
			case b >= '0' && b <= '9':
				n += int(b - '0')
			case b >= 'a' && b <= 'f':
				n += int(b-'a') + 10
			case b >= 'A' && b <= 'F':
				n += int(b-'A') + 10
			default:
				return -1
			}
		}
		return n
	}
	for i := 1; i+1 < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		n := hex4(raw[i+1 : i+5])
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n >= 0xd800 && n <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low := hex4(raw[i+3 : i+7])
			if low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

// Message permits an explicit zero-byte value, but never invents one when the
// input is missing. No trimming: Base64 encodings of spaces/newlines are data.
func Message(value string, provided bool, label string) ([]byte, error) {
	if value == "" && !provided {
		return nil, fmt.Errorf("%s未提供；零字节消息请显式提供 input 或确认 messageConfirmed", label)
	}
	if strings.ContainsAny(value, "\r\n\t ") {
		return nil, fmt.Errorf("%s不是规范 Base64", label)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s不是有效 Base64：%w", label, err)
	}
	if decoded == nil {
		decoded = make([]byte, 0)
	}
	return decoded, nil
}

// Empty purpose retains the existing encrypt default only for key generation.
func ValidatePurpose(command, purpose string) error {
	if command != "sm9GenerateMaster" && command != "sm9GenerateUser" {
		return nil
	}
	switch purpose {
	case "", "sign", "encrypt", "agreement":
		return nil
	}
	return fmt.Errorf("SM9 密钥用途必须为 sign、encrypt 或 agreement；不接受 %q", purpose)
}
