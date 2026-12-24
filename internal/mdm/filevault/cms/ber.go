// Package cms includes BER normalisation adapted from
// github.com/smallstep/pkcs7 v0.2.3/ber.go. Its MIT notice is retained in
// LICENSE.smallstep-pkcs7 beside this file.
package cms

import (
	"errors"
)

// normalizeBER accepts definite and indefinite BER within fixed byte, depth,
// and element limits. It produces definite-length DER before ASN.1 decoding.
func normalizeBER(input []byte) ([]byte, error) {
	if len(input) == 0 || len(input) > maxCMSBytes {
		return nil, errors.New("CMS size invalid")
	}
	nodes := 0
	encoded, consumed, err := normalizeElement(input, 0, &nodes)
	if err != nil || consumed != len(input) {
		return nil, errors.New("BER root invalid")
	}
	return encoded, nil
}

func normalizeElement(input []byte, depth int, nodes *int) ([]byte, int, error) {
	if depth > maxNesting || len(input) < 2 || *nodes >= maxElements {
		return nil, 0, errors.New("BER bounds exceeded")
	}
	*nodes++
	tag := input[0]
	if tag&0x1f == 0x1f || tag == 0 {
		return nil, 0, errors.New("unsupported BER tag")
	}
	length, header, indefinite, err := berLength(input[1:])
	if err != nil {
		return nil, 0, err
	}
	header++
	if indefinite && tag&0x20 == 0 {
		return nil, 0, errors.New("primitive indefinite BER")
	}
	if !indefinite && length > len(input)-header {
		return nil, 0, errors.New("BER length exceeds input")
	}
	if tag&0x20 == 0 {
		return encodeDER(tag, input[header:header+length]), header + length, nil
	}
	pos := header
	limit := len(input)
	if !indefinite {
		limit = header + length
	}
	var body []byte
	flatten := tag == 0x24 || tag == 0xa0 && depth > 2 // constructed OCTET STRING / implicit encryptedContent
	for pos < limit {
		if indefinite && limit-pos >= 2 && input[pos] == 0 && input[pos+1] == 0 {
			pos += 2
			if flatten {
				tag &^= 0x20
			}
			return encodeDER(tag, body), pos, nil
		}
		child, consumed, childErr := normalizeElement(input[pos:limit], depth+1, nodes)
		if childErr != nil || consumed <= 0 {
			return nil, 0, errors.New("BER child invalid")
		}
		if flatten {
			if child[0] != 0x04 {
				return nil, 0, errors.New("constructed OCTET child invalid")
			}
			childLength, childHeader, _, parseErr := berLength(child[1:])
			if parseErr != nil {
				return nil, 0, parseErr
			}
			body = append(body, child[childHeader+1:childHeader+1+childLength]...)
		} else {
			body = append(body, child...)
		}
		pos += consumed
		if len(body) > maxCMSBytes {
			return nil, 0, errors.New("BER content exceeds limit")
		}
	}
	if indefinite {
		return nil, 0, errors.New("BER missing end-of-content")
	}
	if flatten {
		tag &^= 0x20
	}
	return encodeDER(tag, body), pos, nil
}

func berLength(input []byte) (length, consumed int, indefinite bool, err error) {
	if len(input) == 0 {
		return 0, 0, false, errors.New("BER length missing")
	}
	first := input[0]
	if first < 0x80 {
		return int(first), 1, false, nil
	}
	if first == 0x80 {
		return 0, 1, true, nil
	}
	n := int(first & 0x7f)
	if n == 0 || n > 3 || len(input) < n+1 {
		return 0, 0, false, errors.New("BER length invalid")
	}
	for _, part := range input[1 : n+1] {
		length = length<<8 | int(part)
	}
	if length > maxCMSBytes || length < 0 {
		return 0, 0, false, errors.New("BER length exceeds limit")
	}
	return length, n + 1, false, nil
}

func encodeDER(tag byte, content []byte) []byte {
	length := len(content)
	result := make([]byte, 0, length+4)
	result = append(result, tag)
	switch {
	case length < 128:
		result = append(result, byte(length))
	case length < 256:
		result = append(result, 0x81, byte(length))
	default:
		result = append(result, 0x82, byte(length>>8), byte(length)) // #nosec G115 -- normaliser limits length to 16 KiB.
	}
	return append(result, content...)
}
