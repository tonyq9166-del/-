package main

// This reader is intentionally scoped to CMS EnvelopedData. It walks the
// original BER slices; it never re-encodes SignedData, PDF Contents or ByteRange.
import (
	"bytes"
	"encoding/asn1"
	"fmt"
)

type cmsPDFBERNode struct {
	tag        byte
	full, body []byte
	children   []cmsPDFBERNode
	indefinite bool
}

func cmsPDFReadBER(data []byte, depth int, budget *int) (cmsPDFBERNode, int, error) {
	var n cmsPDFBERNode
	*budget--
	if depth > 32 || *budget < 0 || len(data) < 2 {
		return n, 0, fmt.Errorf("CMS BER截断或超过32层/8192字段限制")
	}
	n.tag = data[0]
	if n.tag&31 == 31 || n.tag == 0 {
		return n, 0, fmt.Errorf("CMS BER标签不受支持或EOC位置错误")
	}
	head, end := 2, 0
	if data[1] == 128 {
		if n.tag&32 == 0 {
			return n, 0, fmt.Errorf("原始BER值不能使用不定长")
		}
		n.indefinite = true
	} else {
		length := int(data[1])
		if length > 128 {
			size := length & 127
			if size > 4 || size == 0 || len(data) < 2+size || data[2] == 0 {
				return n, 0, fmt.Errorf("CMS BER长度编码错误")
			}
			head += size
			length = 0
			for _, b := range data[2:head] {
				length = length<<8 | int(b)
			}
			if length < 128 {
				return n, 0, fmt.Errorf("CMS BER长度非最短")
			}
		}
		if length > cmsPDFMaterialLimit || length > len(data)-head {
			return n, 0, fmt.Errorf("CMS BER长度越界")
		}
		end = head + length
	}
	if n.tag&32 != 0 {
		offset := head
		for {
			if n.indefinite {
				if offset+2 > len(data) {
					return n, 0, fmt.Errorf("CMS BER缺少EOC")
				}
				if data[offset] == 0 && data[offset+1] == 0 {
					n.body = data[head:offset]
					end = offset + 2
					break
				}
			} else if offset == end {
				n.body = data[head:end]
				break
			}
			if offset >= len(data) || (!n.indefinite && offset >= end) {
				return n, 0, fmt.Errorf("CMS BER子字段越界")
			}
			remaining := data[offset:]
			if !n.indefinite {
				remaining = data[offset:end]
			}
			child, used, err := cmsPDFReadBER(remaining, depth+1, budget)
			if err != nil {
				return n, 0, err
			}
			n.children = append(n.children, child)
			offset += used
		}
	} else {
		n.body = data[head:end]
		// Values used by this profile retain strict DER primitive semantics, so
		// non-minimal integers/OIDs cannot slip through a BER parent.
		if n.tag&192 == 0 {
			if err := cmsPDFCheckDER(data[:end], 0); err != nil {
				return n, 0, err
			}
		}
	}
	n.full = data[:end]
	return n, end, nil
}

func cmsPDFBER(data []byte) (cmsPDFBERNode, error) {
	budget := 8192
	n, used, err := cmsPDFReadBER(data, 0, &budget)
	if err != nil {
		return n, err
	}
	if used != len(data) {
		return n, fmt.Errorf("CMS BER尾部存在额外数据")
	}
	return n, nil
}

func cmsPDFNodeDecode(n cmsPDFBERNode, value any, label string) error {
	// AlgorithmIdentifiers, identifiers and key parameters remain their exact
	// DER encodings. BER support applies to envelope containers and octet chunks.
	if err := cmsPDFCheckDER(n.full, 0); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return strictDER2026(n.full, value, label)
}

func cmsPDFBEROctets(n cmsPDFBERNode, rootTag byte, limit int) ([]byte, error) {
	if n.tag == rootTag && n.tag&32 == 0 {
		if len(n.body) > limit {
			return nil, fmt.Errorf("CMS OCTET STRING超长")
		}
		return n.body, nil
	}
	if n.tag != rootTag|32 {
		return nil, fmt.Errorf("CMS OCTET STRING构造型标签错误")
	}
	var out []byte
	for _, child := range n.children {
		p, err := cmsPDFBEROctets(child, 4, limit-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
	}
	return out, nil
}

type cmsPDFParsedEnvelope struct {
	version    int
	recipients []cmsPDFBERNode
	eci        cmsPDFEncryptedContent
}

func cmsPDFParseEnvelope(data []byte) (cmsPDFParsedEnvelope, error) {
	var e cmsPDFParsedEnvelope
	outer, err := cmsPDFBER(data)
	if err != nil {
		return e, err
	}
	if outer.tag != 48 || len(outer.children) != 2 {
		return e, fmt.Errorf("CMS ContentInfo必须恰有两个字段")
	}
	var typ asn1.ObjectIdentifier
	if err = cmsPDFNodeDecode(outer.children[0], &typ, "CMS内容类型"); err != nil {
		return e, err
	}
	if typ.String() != "1.2.840.113549.1.7.3" {
		return e, fmt.Errorf("仅支持id-envelopedData")
	}
	wrapper := outer.children[1]
	if wrapper.tag != 160 || len(wrapper.children) != 1 {
		return e, fmt.Errorf("CMS内容必须为单一显式[0]")
	}
	body := wrapper.children[0]
	if body.tag != 48 || len(body.children) != 3 {
		return e, fmt.Errorf("EnvelopedData当前仅支持version、recipientInfos、encryptedContentInfo")
	}
	if err = cmsPDFNodeDecode(body.children[0], &e.version, "EnvelopedData版本"); err != nil {
		return e, err
	}
	recipients := body.children[1]
	if recipients.tag != 49 || len(recipients.children) < 1 || len(recipients.children) > 64 {
		return e, fmt.Errorf("EnvelopedData须有1..64个收件人")
	}
	// Definite-length DER sets keep their pre-existing canonical-order contract.
	// Streaming BER indefinite sets are not required to be sorted.
	if !recipients.indefinite {
		for i := 1; i < len(recipients.children); i++ {
			if bytes.Compare(recipients.children[i-1].full, recipients.children[i].full) > 0 {
				return e, fmt.Errorf("CMS定长SET未排序")
			}
		}
	}
	e.recipients = recipients.children
	content := body.children[2]
	if content.tag != 48 || len(content.children) != 3 {
		return e, fmt.Errorf("EncryptedContentInfo必须恰有三个字段")
	}
	if err = cmsPDFNodeDecode(content.children[0], &e.eci.Type, "CMS内部类型"); err != nil {
		return e, err
	}
	if err = cmsPDFNodeDecode(content.children[1], &e.eci.Algorithm, "CMS内容算法"); err != nil {
		return e, err
	}
	cipher, err := cmsPDFBEROctets(content.children[2], 128, 32)
	if err != nil {
		return e, err
	}
	e.eci.Content = asn1.RawValue{Class: 2, Tag: 0, Bytes: cipher}
	return e, nil
}
