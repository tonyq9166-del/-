package pkcs7

// Local compatibility patch: CMS IssuerAndSerialNumber identifies an X.501
// Name, not its particular DirectoryString encoding. This matcher preserves
// RDN order, attribute OIDs and multiplicity, and never changes signed bytes.
// It follows the existing frontend's documented matching attributes; private
// or unknown matching rules retain their original type and value bytes.
import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// IssuerNamesEqual compares supported X.509 Name attribute semantics. Failure
// to parse is a failed match. This establishes neither certificate trust nor a
// certificate relationship on its own; callers must also bind the serial and
// reject multiple candidates.
func IssuerNamesEqual(left, right []byte) bool {
	a, ok := canonicalIssuerName(left)
	if !ok {
		return false
	}
	b, ok := canonicalIssuerName(right)
	return ok && bytes.Equal(a, b)
}

func nameChildren(data []byte, tag int) ([]asn1.RawValue, bool) {
	var root asn1.RawValue
	rest, err := asn1.Unmarshal(data, &root)
	if err != nil || len(rest) != 0 || root.Class != 0 || root.Tag != tag || !root.IsCompound {
		return nil, false
	}
	var children []asn1.RawValue
	for data = root.Bytes; len(data) != 0; {
		var child asn1.RawValue
		data, err = asn1.Unmarshal(data, &child)
		if err != nil || len(children) >= 256 {
			return nil, false
		}
		children = append(children, child)
	}
	return children, true
}

func canonicalIssuerName(data []byte) ([]byte, bool) {
	if len(data) == 0 || len(data) > 65536 {
		return nil, false
	}
	rdns, ok := nameChildren(data, asn1.TagSequence)
	if !ok || len(rdns) == 0 {
		return nil, false
	}
	canonical := make([][]string, 0, len(rdns))
	for _, rdn := range rdns {
		avas, valid := nameChildren(rdn.FullBytes, asn1.TagSet)
		if !valid || len(avas) == 0 {
			return nil, false
		}
		values := make([]string, 0, len(avas))
		for _, ava := range avas {
			fields, valid := nameChildren(ava.FullBytes, asn1.TagSequence)
			if !valid || len(fields) != 2 {
				return nil, false
			}
			var oid asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(fields[0].FullBytes, &oid)
			if err != nil || len(rest) != 0 {
				return nil, false
			}
			value, attributeOID := fields[1], oid.String()
			text, decoded := issuerNameText(value)
			prepared := []any{"raw", value.Class, value.Tag, value.IsCompound, hex.EncodeToString(value.Bytes)}
			directory := issuerNameCaseIgnoreOID(attributeOID) && (value.Tag == 12 || value.Tag == 19 || value.Tag == 20 || value.Tag == 28 || value.Tag == 30)
			ia5 := value.Tag == 22 && (attributeOID == "1.2.840.113549.1.9.1" || attributeOID == "0.9.2342.19200300.100.1.25")
			if decoded && (directory || ia5) {
				prepared = []any{"text", prepareIssuerNameText(text)}
			}
			encoded, _ := json.Marshal([]any{attributeOID, prepared})
			values = append(values, string(encoded))
		}
		sort.Strings(values)
		canonical = append(canonical, values)
	}
	encoded, err := json.Marshal(canonical)
	return encoded, err == nil
}

func issuerNameCaseIgnoreOID(oid string) bool {
	const suffixes = ",3,4,5,6,7,8,9,10,11,12,15,17,18,19,27,41,42,43,44,46,51,54,65,97,"
	return strings.HasPrefix(oid, "2.5.4.") && strings.Contains(suffixes, ","+strings.TrimPrefix(oid, "2.5.4.")+",") || oid == "0.9.2342.19200300.100.1.1"
}

func issuerNameText(value asn1.RawValue) (string, bool) {
	if value.Class != 0 || value.IsCompound {
		return "", false
	}
	b := value.Bytes
	if value.Tag == 12 {
		return string(b), utf8.Valid(b)
	}
	if value.Tag == 19 || value.Tag == 22 || value.Tag == 26 {
		for _, c := range b {
			if c > 127 {
				return "", false
			}
		}
		return string(b), true
	}
	width := 0
	if value.Tag == 20 {
		width = 1
	} // Existing frontend convention: Latin-1, not full T.61.
	if value.Tag == 30 {
		width = 2
	}
	if value.Tag == 28 {
		width = 4
	}
	if width == 0 || len(b)%width != 0 {
		return "", false
	}
	var text strings.Builder
	for i := 0; i < len(b); i += width {
		var code uint32
		for _, c := range b[i : i+width] {
			code = code<<8 | uint32(c)
		}
		if code > utf8.MaxRune || code >= 0xd800 && code <= 0xdfff {
			return "", false
		}
		text.WriteRune(rune(code))
	}
	return text.String(), true
}

func prepareIssuerNameText(text string) string {
	// RFC 4518 mapping and insignificant-space rules, aligned with the current
	// frontend. x/text supplies real Unicode normalization and full case fold.
	text = strings.Map(func(c rune) rune {
		if c <= 8 || c >= 14 && c <= 31 || c >= 0x7f && c <= 0x84 || c >= 0x86 && c <= 0x9f || c == 0xad || c == 0x34f || c == 0x6dd || c == 0x70f || c == 0x1806 || c >= 0x180b && c <= 0x180e || c >= 0x200b && c <= 0x200f || c >= 0x202a && c <= 0x202e || c >= 0x2060 && c <= 0x2063 || c >= 0x206a && c <= 0x206f || c >= 0xfe00 && c <= 0xfe0f || c == 0xfeff || c >= 0xfff9 && c <= 0xfffc || c >= 0x1d173 && c <= 0x1d17a || c == 0xe0001 || c >= 0xe0020 && c <= 0xe007f {
			return -1
		}
		if c >= 9 && c <= 13 || c == 0x85 || c == 0xa0 || c == 0x1680 || c >= 0x2000 && c <= 0x200a || c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000 {
			return ' '
		}
		return c
	}, text)
	text = norm.NFKC.String(cases.Fold().String(norm.NFKC.String(text)))
	runes := []rune(text)
	for i, c := range runes {
		if c == ' ' && (i+1 == len(runes) || !unicode.IsMark(runes[i+1])) {
			runes[i] = 0
		}
	}
	parts := strings.Split(strings.Trim(string(runes), "\x00"), "\x00")
	filtered := parts[:0]
	for _, p := range parts {
		if p != "" {
			filtered = append(filtered, p)
		}
	}
	return strings.Join(filtered, " ")
}
