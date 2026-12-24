package pkcs7

// Controlled compatibility patch: newly accepted leading-zero BER lengths
// must remain outside signed attributes. Existing previously accepted BER
// attribute compatibility is unchanged. RFC5652 sections 2, 5.3 and 5.4.
import (
	"bytes"
	"encoding/asn1"
	"errors"
)

func hasNewBERLength(obj asn1Object) bool {
	switch n := obj.(type) {
	case asn1Primitive:
		return n.leadingZeroLength
	case asn1Structured:
		if n.leadingZeroLength {
			return true
		}
		for _, child := range n.content {
			if hasNewBERLength(child) {
				return true
			}
		}
	}
	return false
}

func checkNewBERLengthSignedAttributes(obj asn1Object) error {
	ci, ok := obj.(asn1Structured)
	if !ok || !bytes.Equal(ci.tagBytes, []byte{48}) || len(ci.content) != 2 {
		return nil // The ordinary CMS parser reports unrelated structural errors.
	}
	var oid asn1.ObjectIdentifier
	encodedOID := new(bytes.Buffer)
	if err := ci.content[0].EncodeTo(encodedOID); err != nil {
		return err
	}
	if _, err := asn1.Unmarshal(encodedOID.Bytes(), &oid); err != nil || (!oid.Equal(OIDSignedData) && !oid.Equal(SM2OIDSignedData)) {
		return nil
	}
	wrapped, ok := ci.content[1].(asn1Structured)
	if !ok || len(wrapped.content) != 1 {
		return nil
	}
	sd, ok := wrapped.content[0].(asn1Structured)
	if !ok || len(sd.content) < 4 {
		return nil
	}
	signers, ok := sd.content[len(sd.content)-1].(asn1Structured)
	if !ok || !bytes.Equal(signers.tagBytes, []byte{49}) {
		return nil
	}
	for _, signer := range signers.content {
		si, ok := signer.(asn1Structured)
		if !ok || len(si.content) < 4 {
			continue
		}
		attrs, ok := si.content[3].(asn1Structured)
		if !ok || !bytes.Equal(attrs.tagBytes, []byte{160}) {
			continue // SignedData without signedAttrs signs original content.
		}
		if !hasNewBERLength(attrs) {
			continue
		}
		canonical := new(bytes.Buffer)
		if err := attrs.EncodeTo(canonical); err != nil {
			return err
		}
		if !bytes.Equal(canonical.Bytes(), attrs.original) {
			return errors.New("pkcs7: original signedAttrs must be DER; BER envelope conversion cannot repair signed bytes")
		}
		tbs := append([]byte(nil), attrs.original...)
		tbs[0] = 49 // RFC5652: retain original length/content, only change SET tag.
		var values []attribute
		rest, err := asn1.UnmarshalWithParams(tbs, &values, "set")
		if err != nil || len(rest) != 0 {
			return errors.New("pkcs7: original signedAttrs DER is invalid")
		}
		actual, err := marshalAttributes(values)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, tbs) {
			return errors.New("pkcs7: actual signedAttrs input differs from original DER SET")
		}
	}
	return nil
}
