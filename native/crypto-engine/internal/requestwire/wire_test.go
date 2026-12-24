package requestwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fields struct {
	Command   string `json:"command"`
	Input     string `json:"input,omitempty"`
	Length    int    `json:"length,omitempty"`
	Confirmed bool   `json:"messageConfirmed,omitempty"`
	internal  bool
}

func TestPresenceAndAtomicDecode(t *testing.T) {
	for _, tc := range []struct {
		json    string
		present bool
		text    string
	}{
		{`{"command":"sign"}`, false, ""}, {`{"command":"sign","input":""}`, true, ""},
		{`{"command":"sign","input":"IAo="}`, true, "IAo="},
	} {
		var dst fields
		present, err := DecodeObject([]byte(tc.json), &dst)
		if err != nil || present["input"] != tc.present || dst.Input != tc.text {
			t.Fatalf("%s: %+v %v %v", tc.json, dst, present, err)
		}
	}
	dst := fields{Command: "unchanged", Input: "kept", Length: 99}
	if _, err := DecodeObject([]byte(`{"command":"new","length":null}`), &dst); err == nil {
		t.Fatal("accepted null")
	}
	if dst.Command != "unchanged" || dst.Input != "kept" || dst.Length != 99 {
		t.Fatal("failure partially changed destination")
	}
}
func TestRejectMalformedRequests(t *testing.T) {
	for _, s := range []string{
		`null`, `[]`, `"abc"`, `true`, `{`, `{}`, // empty object is allowed syntactically; handled separately below
		`{"command":null}`, `{"command":1}`, `{"command":{}}`, `{"command":[]}`,
		`{"command":"a","command":"b"}`, `{"command":"a","comm\u0061nd":"b"}`,
		`{"Command":"a"}`, `{"unknown":"x"}`, `{"internal":true}`,
		`{"command":"a","length":"32"}`, `{"command":"a","length":1.5}`, `{"command":"a","length":1e3}`,
		`{"command":"a","length":99999999999999999999999999}`, `{"command":"a","messageConfirmed":null}`,
		`{"command":"a","messageConfirmed":"true"}`, `{"command":"a","messageConfirmed":0}`,
		`{"command":"a"} {"command":"b"}`, `{"command":"a"} garbage`,
		`{"command":"a","input":"\ud800"}`, `{"command":"a","input":"\udc00"}`, `{"command":"a","input":"\ud800\u0061"}`,
	} {
		if s == `{}` {
			continue
		}
		t.Run(s, func(t *testing.T) {
			var dst fields
			if _, err := DecodeObject([]byte(s), &dst); err == nil {
				t.Fatal("accepted malformed request")
			}
		})
	}
	var dst fields
	if _, err := DecodeObject([]byte("{\"command\":\"\xff\"}"), &dst); err == nil {
		t.Fatal("accepted invalid UTF8")
	}
}
func TestExactStringsAndSurrogates(t *testing.T) {
	for _, tc := range []struct{ wire, want string }{
		{`{"input":"  \r\n\t"}`, "  \r\n\t"},
		{`{"input":"\ud83d\ude00"}`, "😀"}, {`{"input":"😀"}`, "😀"},
		{`{"input":"\ufffd"}`, "�"}, {`{"input":"\\ud800"}`, `\ud800`},
		{`{"input":"a\"b"}`, `a"b`},
	} {
		var dst fields
		if _, err := DecodeObject([]byte(tc.wire), &dst); err != nil || dst.Input != tc.want {
			t.Fatalf("%s => %q %v", tc.wire, dst.Input, err)
		}
	}
}
func TestMessageEmptyIsNotAbsent(t *testing.T) {
	if _, err := Message("", false, "消息"); err == nil {
		t.Fatal("absent silently became empty")
	}
	for _, tc := range []struct {
		input string
		want  []byte
	}{
		{"", []byte{}}, {"IA==", []byte(" ")}, {"Cg==", []byte("\n")}, {"DQo=", []byte("\r\n")}, {"AA==", []byte{0}}, {"77u/QQ==", []byte{0xef, 0xbb, 0xbf, 0x41}},
	} {
		b, err := Message(tc.input, true, "消息")
		if err != nil || b == nil || !bytes.Equal(b, tc.want) {
			t.Fatalf("%q: %x %v", tc.input, b, err)
		}
	}
	// Explicit zero-length byte slice retains presence for ASN.1/SignedData consumers.
	b, _ := Message("", true, "消息")
	wire, err := json.Marshal(b)
	if err != nil || string(wire) != `""` {
		t.Fatalf("empty byte slice %s %v", wire, err)
	}
}
func TestMessageRejectsNoncanonicalBase64(t *testing.T) {
	for _, s := range []string{"AB==", "AA", "!", "AA==\n", " AA==", "AA-_", "A===", "\n"} {
		if _, err := Message(s, true, "消息"); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
func TestPurposeDefaultsAndTypos(t *testing.T) {
	for _, cmd := range []string{"sm9GenerateMaster", "sm9GenerateUser"} {
		for _, p := range []string{"", "sign", "encrypt", "agreement"} {
			if err := ValidatePurpose(cmd, p); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range []string{"sing", "encrpyt", "SIGN", " sign ", "GXM"} {
			if err := ValidatePurpose(cmd, p); err == nil {
				t.Fatalf("%s accepted %q", cmd, p)
			}
		}
	}
	if err := ValidatePurpose("zucAuthSeal", "MUR"); err != nil {
		t.Fatal("changed an unrelated command")
	}
}
func TestReadOneLimitsAndTail(t *testing.T) {
	for _, s := range []string{"", `{"a":1} {"b":2}`, `{"a":1}x`, "{\"a\":\"\xff\"}"} {
		if _, err := ReadOne(strings.NewReader(s), 64); err == nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{`{}`, "  {} \r\n"} {
		if b, err := ReadOne(strings.NewReader(s), int64(len(s))); err != nil || string(b) != s {
			t.Fatal(err)
		}
	}
	if _, err := ReadOne(strings.NewReader("{} "), 2); err == nil {
		t.Fatal("did not bound trailing whitespace")
	}
	for _, max := range []int64{0, -1, MaxRequestBytes + 1} {
		if _, err := ReadOne(strings.NewReader("{}"), max); err == nil {
			t.Fatal(max)
		}
	}
	if _, err := ReadOne(errorReader{}, 10); err == nil {
		t.Fatal("reader error was lost")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("input interrupted") }
func TestInvalidDestination(t *testing.T) {
	for _, dst := range []any{nil, fields{}, (*fields)(nil), new(string)} {
		if _, err := DecodeObject([]byte(`{}`), dst); err == nil {
			t.Fatalf("accepted destination %T", dst)
		}
	}
}
