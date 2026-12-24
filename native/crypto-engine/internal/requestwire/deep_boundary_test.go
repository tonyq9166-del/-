package requestwire

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
)

type boundaryRequest struct {
	Command  string `json:"command"`
	Input    string `json:"input"`
	Detached bool   `json:"detached"`
	Count    int    `json:"count"`
	private  string
	Ignored  string `json:"-"`
}

type boundaryReader struct {
	data  []byte
	chunk int
	fault error
}

func (r *boundaryReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		if r.fault != nil {
			return 0, r.fault
		}
		return 0, io.EOF
	}
	n := len(p)
	if n > r.chunk {
		n = r.chunk
	}
	if n > len(r.data) {
		n = len(r.data)
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}
func TestRequestBoundaryStreamingAndBudget(t *testing.T) {
	text := []byte(" \n{\"command\":\"测试😀\",\"input\":\"AA==\"}\t")
	for _, chunk := range []int{1, 2, 7, 64} {
		t.Run(fmt.Sprint(chunk), func(t *testing.T) {
			got, err := ReadOne(&boundaryReader{data: bytes.Clone(text), chunk: chunk}, int64(len(text)))
			if err != nil || !bytes.Equal(got, text) {
				t.Fatalf("%q %v", got, err)
			}
			var req boundaryRequest
			presence, err := DecodeObject(got, &req)
			if err != nil || req.Command != "测试😀" || req.Input != "AA==" || !presence["input"] {
				t.Fatalf("%+v %v", req, err)
			}
		})
	}
	for _, budget := range []int64{-1, 0, int64(len(text) - 1), MaxRequestBytes + 1} {
		if _, err := ReadOne(bytes.NewReader(text), budget); err == nil {
			t.Fatal("invalid budget accepted", budget)
		}
	}
	for _, text := range []string{"", " \n\t", "{}{}", "{} trailing", "{\"input\":}", "{\"input\":\"\xff\"}", "\xef\xbb\xbf{}"} {
		if _, err := ReadOne(strings.NewReader(text), 1024); err == nil {
			t.Fatalf("invalid stream accepted %q", text)
		}
	}
	fault := errors.New("read fault")
	if _, err := ReadOne(&boundaryReader{data: []byte("{}"), chunk: 1, fault: fault}, 32); !errors.Is(err, fault) {
		t.Fatal("reader error lost", err)
	}
	// ReadOne validates one JSON value; DecodeObject imposes the object boundary.
	for _, v := range []string{"null", "[]", "1", "\"text\""} {
		b, err := ReadOne(strings.NewReader(v), 64)
		if err != nil {
			t.Fatal(err)
		}
		var out boundaryRequest
		if _, err = DecodeObject(b, &out); err == nil {
			t.Fatal("non-object accepted", v)
		}
	}
}
func TestRequestBoundaryExactFieldsAndTransaction(t *testing.T) {
	bad := []string{
		`{"command":"a","command":"b"}`, `{"command":"a","\u0063ommand":"b"}`,
		`{"Command":"wrong case"}`, `{"COMMAND":"wrong case"}`, `{"unknown":"x"}`, `{"private":"x"}`, `{"Ignored":"x"}`,
		`{"command":null}`, `{"input":7}`, `{"detached":"false"}`, `{"count":"2"}`, `{"count":1.5}`, `{"count":1e1}`,
		`{"count":9223372036854775808}`, `{"command":{}}`, `{"command":[]}`, `{"detached":1}`,
		`{"command":"good","count":false}`, `{"command":"good","input":"\ud800"}`, `{"input":"\udc00"}`,
		`{"input":"\ud800x"}`, `{"input":"\ud800\ud800"}`, `{"input":"\udc00\ud800"}`, `{} {}`,
	}
	for i, text := range bad {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			out := boundaryRequest{Command: "retained", Input: "original", Detached: true, Count: 42, private: "own"}
			before := out
			if presence, err := DecodeObject([]byte(text), &out); err == nil || presence != nil {
				t.Fatalf("bad input accepted %s: %+v", text, out)
			}
			if !reflect.DeepEqual(out, before) {
				t.Fatal("partial assignment", out)
			}
		})
	}
	for _, dst := range []any{nil, (*boundaryRequest)(nil), boundaryRequest{}, new(int), &[]string{}} {
		if _, err := DecodeObject([]byte(`{}`), dst); err == nil {
			t.Fatalf("invalid destination %T", dst)
		}
	}
	type nested struct {
		Data []string `json:"data"`
	}
	if _, err := DecodeObject([]byte(`{"data":[]}`), &nested{}); err == nil {
		t.Fatal("unsupported field type accepted")
	}
}
func TestRequestBoundaryUnicodeAndPresence(t *testing.T) {
	cases := map[string]string{
		`"中文😀𠀀"`: "中文😀𠀀", `"\ud83d\ude00"`: "😀", `"\uD840\uDC00"`: "𠀀",
		`"\ufffd"`: "�", `"�"`: "�", `"\\ud800"`: `\ud800`,
		`"\u0000\ufeff \r\n"`: "\x00\ufeff \r\n", `""`: "",
	}
	for jsonValue, want := range cases {
		t.Run(jsonValue, func(t *testing.T) {
			var out boundaryRequest
			presence, err := DecodeObject([]byte(`{"input":`+jsonValue+`,"detached":false,"count":0}`), &out)
			if err != nil || out.Input != want || !presence["input"] || !presence["detached"] || !presence["count"] || presence["command"] {
				t.Fatalf("%q %+v %v", out.Input, presence, err)
			}
		})
	}
	out := boundaryRequest{Input: "old", Detached: true, Count: 7}
	presence, err := DecodeObject([]byte(`{}`), &out)
	if err != nil || presence["input"] || out.Input != "" || out.Detached || out.Count != 0 {
		t.Fatalf("missing fields not reset atomically: %+v %v", out, err)
	}
}
func TestRequestBoundaryBase64Bytes(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	for _, want := range [][]byte{nil, {}, all, {0}, {255}, {0, 255}, {' ', '\r', '\n'}, []byte("密评😀\ufeff")} {
		text := base64.StdEncoding.EncodeToString(want)
		got, err := Message(text, true, "message")
		if err != nil || !bytes.Equal(got, want) || got == nil {
			t.Fatalf("lost explicit bytes %x %v", want, err)
		}
	}
	if _, err := Message("", false, "message"); err == nil {
		t.Fatal("missing message became empty")
	}
	for _, v := range []string{"AR==", "AA", "_w==", "/x==", "AA===", "AA==\n", " AA==", "AA==\t", "A A==", "AA==AA=="} {
		if _, err := Message(v, true, "message"); err == nil {
			t.Fatal("noncanonical Base64 accepted", v)
		}
	}
}
func TestRequestBoundaryContentSelection(t *testing.T) {
	empty := make([]byte, 0)
	message := []byte("exact\x00密评😀\ufeff")
	encoded := base64.StdEncoding.EncodeToString(message)
	// Attach explicitly selects the embedded bytes; supplied external text is not
	// used as a replacement. These are content-source checks, NOT CMS verification.
	for _, v := range [][]byte{empty, message} {
		if err := ValidateContentSelection(v, false, "not-used", false); err != nil {
			t.Fatal(err)
		}
	}
	if err := ValidateContentSelection(nil, false, "", true); err == nil {
		t.Fatal("absent embedded content became empty")
	}
	for _, tc := range []struct {
		embedded []byte
		input    string
		provided bool
		ok       bool
	}{
		{nil, "", false, false}, {nil, "", true, true}, {empty, "", true, true}, {nil, encoded, true, true},
		{message, encoded, true, true}, {empty, encoded, true, false}, {message, "", true, false}, {message, "AA==", true, false},
		{nil, "AR==", true, false},
	} {
		before := bytes.Clone(tc.embedded)
		err := ValidateContentSelection(tc.embedded, true, tc.input, tc.provided)
		if (err == nil) != tc.ok {
			t.Fatalf("selection %x %q %v: %v", tc.embedded, tc.input, tc.provided, err)
		}
		if !bytes.Equal(before, tc.embedded) {
			t.Fatal("embedded bytes overwritten")
		}
	}
}
func TestRequestBoundaryPurpose(t *testing.T) {
	for _, command := range []string{"sm9GenerateMaster", "sm9GenerateUser"} {
		for _, purpose := range []string{"", "sign", "encrypt", "agreement"} {
			if err := ValidatePurpose(command, purpose); err != nil {
				t.Fatal(err)
			}
		}
		for _, purpose := range []string{"SIGN", " sign ", "unknown", "encryption"} {
			if err := ValidatePurpose(command, purpose); err == nil {
				t.Fatal("invalid purpose accepted", purpose)
			}
		}
	}
	if err := ValidatePurpose("otherCommand", "otherValue"); err != nil {
		t.Fatal("purpose helper silently became a global command dispatcher")
	}
}
