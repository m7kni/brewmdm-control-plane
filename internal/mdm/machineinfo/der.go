package machineinfo

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"time"
	"unicode/utf8"
)

// Prewalk operates before any ASN.1/X.509 dependency parse, including all
// constructed context tags. Lengths are checked against remaining input before
// arithmetic or allocation. Only the explicitly validated universal type subset
// below is admitted; unsupported ASN.1 types never fall through unchecked.
// Non-universal primitive contents are opaque without an implicit-tag schema.
func walkDER(raw []byte, b budgets) error {
	elements := 0
	var walk func([]byte, int, string) (int, error)
	walk = func(data []byte, depth int, role string) (int, error) {
		if depth > b.DERDepth || elements >= b.DERElements {
			return 0, errBudget()
		}
		elements++
		if len(data) < 2 {
			return 0, ErrInvalidDocument
		}
		tag := data[0]
		number := int(tag & 31)
		pos := 1
		if number == 31 {
			number = 0
			if data[pos]&127 == 0 {
				return 0, ErrInvalidDocument
			}
			for {
				if pos >= len(data) {
					return 0, ErrInvalidDocument
				}
				c := data[pos]
				pos++
				if number > (int(^uint(0)>>1)-int(c&127))/128 {
					return 0, ErrUnsupported
				}
				number = number*128 + int(c&127)
				if c&128 == 0 {
					break
				}
			}
			if number < 31 {
				return 0, ErrInvalidDocument
			}
		}
		if pos >= len(data) {
			return 0, ErrInvalidDocument
		}
		n := int(data[pos])
		pos++
		if n&128 != 0 {
			count := n & 127
			if count == 0 {
				return 0, ErrUnsupported
			}
			if count > len(data)-pos || data[pos] == 0 {
				return 0, ErrInvalidDocument
			}
			n = 0
			for _, c := range data[pos : pos+count] {
				if n > (len(data)-int(c))/256 {
					return 0, ErrInvalidDocument
				}
				n = n*256 + int(c)
			}
			pos += count
			if n < 128 {
				return 0, ErrInvalidDocument
			}
		}
		if n > len(data)-pos {
			return 0, ErrInvalidDocument
		}
		body := data[pos : pos+n]
		if role == "certificate" && pos+n > b.CertificateBytes {
			return 0, errBudget()
		}
		if tag&32 != 0 {
			if tag>>6 == 0 && tag != 0x30 && tag != 0x31 {
				return 0, ErrUnsupported
			}
			var previous []byte
			index := 0
			for len(body) > 0 {
				if (role == "certificates" && index >= b.Certificates) || (role == "attributes" && index >= b.SignedAttributes) {
					return 0, errBudget()
				}
				used, e := walk(body, depth+1, childRole(role, index))
				if e != nil {
					return 0, e
				}
				if tag == 0x31 && previous != nil && bytes.Compare(previous, body[:used]) > 0 {
					return 0, ErrInvalidDocument
				}
				previous = body[:used]
				body = body[used:]
				index++
			}
		} else if tag>>6 == 0 {
			if e := universalPrimitive(number, body); e != nil {
				return 0, e
			}
		}
		return pos + n, nil
	}
	n, e := walk(raw, 1, "document")
	if e != nil {
		return e
	}
	if n != len(raw) {
		return ErrInvalidDocument
	}
	return nil
}

// Structural roles let the prewalk enforce certificate and attribute budgets
// before any ASN.1 or X.509 library is invoked. parseCMS later validates tags and
// cardinality; roles alone never confer semantic validity.
func childRole(role string, index int) string {
	switch role {
	case "document":
		if index == 1 {
			return "content-wrapper"
		}
	case "content-wrapper":
		if index == 0 {
			return "signed-data"
		}
	case "signed-data":
		if index == 3 {
			return "certificates"
		}
		if index == 4 {
			return "signers"
		}
	case "certificates":
		return "certificate"
	case "signers":
		if index == 0 {
			return "signer"
		}
	case "signer":
		if index == 3 {
			return "attributes"
		}
	}
	return ""
}

// V1 admits BOOLEAN, INTEGER/ENUMERATED, BIT/OCTET STRING, NULL, OID and
// RELATIVE-OID; UTF8/Numeric/Printable/IA5/Visible/Universal/BMP strings; and
// canonical UTC/Generalized time. SEQUENCE/SET recurse in walkDER. In particular
// REAL, legacy stateful string/descriptor types, newer time/IRI types, and other
// universal constructed types are unsupported, not assumed to be valid DER.
// Every admitted family is covered by signed unknown-attribute controls.
func universalPrimitive(number int, b []byte) error {
	n := len(b)
	switch number {
	case 0, 16, 17:
		return ErrInvalidDocument
	case 1:
		if n != 1 || (b[0] != 0 && b[0] != 255) {
			return ErrInvalidDocument
		}
	case 2, 10:
		if n == 0 || (n > 1 && ((b[0] == 0 && b[1]&128 == 0) || (b[0] == 255 && b[1]&128 != 0))) {
			return ErrInvalidDocument
		}
	case 3:
		if n == 0 || b[0] > 7 || (n == 1 && b[0] != 0) || (n > 1 && b[n-1]&byte((1<<b[0])-1) != 0) {
			return ErrInvalidDocument
		}
	case 4: // Arbitrary octets, including encoded extension contents, are opaque.
	case 5:
		if n != 0 {
			return ErrInvalidDocument
		}
	case 6, 13:
		if n == 0 || b[n-1]&128 != 0 {
			return ErrInvalidDocument
		}
		start := true
		for _, c := range b {
			if start && c == 128 {
				return ErrInvalidDocument
			}
			start = c&128 == 0
		}
	case 12:
		if !utf8.Valid(b) {
			return ErrInvalidDocument
		}
	case 18, 19, 22, 26:
		for _, c := range b {
			valid := false
			switch number {
			case 18:
				valid = c == ' ' || (c >= '0' && c <= '9')
			case 19:
				valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || bytes.IndexByte([]byte(" '()+,-./:=?"), c) >= 0
			case 22:
				valid = c <= 0x7f
			case 26:
				valid = c >= 0x20 && c <= 0x7e
			}
			if !valid {
				return ErrInvalidDocument
			}
		}
	case 23, 24:
		if !canonicalDERTime(byte(number), b) {
			return ErrInvalidDocument
		}
	case 28, 30:
		width := 2
		if number == 28 {
			width = 4
		}
		if n%width != 0 {
			return ErrInvalidDocument
		}
		for i := 0; i < n; i += width {
			var r uint32
			if width == 2 {
				r = uint32(binary.BigEndian.Uint16(b[i : i+width]))
			} else {
				r = binary.BigEndian.Uint32(b[i : i+width])
			}
			if r > utf8.MaxRune || (r >= 0xd800 && r <= 0xdfff) {
				return ErrInvalidDocument
			}
		}
	default:
		return ErrUnsupported
	}
	return nil
}

// DER times use Z, include seconds and a valid Gregorian calendar/clock, and
// have no non-minimal fraction. Fractions are checked as digits, never rounded
// or truncated through a nanosecond time parser.
func canonicalDERTime(tag byte, b []byte) bool {
	base := 12
	if tag == 24 {
		base = 14
	}
	if len(b) < base+1 || b[len(b)-1] != 'Z' {
		return false
	}
	for _, c := range b[:base] {
		if c < '0' || c > '9' {
			return false
		}
	}
	if len(b) != base+1 {
		if tag != 24 || b[base] != '.' || len(b) < base+3 || b[len(b)-2] == '0' {
			return false
		}
		for _, c := range b[base+1 : len(b)-1] {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	decimal := func(part []byte) int {
		n := 0
		for _, c := range part {
			n = n*10 + int(c-'0')
		}
		return n
	}
	yearWidth := 2
	if tag == 24 {
		yearWidth = 4
	}
	year := decimal(b[:yearWidth])
	if tag == 23 {
		if year < 50 {
			year += 2000
		} else {
			year += 1900
		}
	}
	if year == 0 {
		return false
	}
	month, day := decimal(b[yearWidth:yearWidth+2]), decimal(b[yearWidth+2:yearWidth+4])
	hour, minute, second := decimal(b[base-6:base-4]), decimal(b[base-4:base-2]), decimal(b[base-2:base])
	checked := time.Date(year, time.Month(month), day, hour, minute, second, 0, time.UTC)
	return checked.Year() == year && int(checked.Month()) == month && checked.Day() == day && checked.Hour() == hour && checked.Minute() == minute && checked.Second() == second
}

func children(v asn1.RawValue) ([]asn1.RawValue, error) {
	data := v.Bytes
	var result []asn1.RawValue
	for len(data) > 0 {
		var child asn1.RawValue
		rest, e := asn1.Unmarshal(data, &child)
		if e != nil {
			return nil, ErrInvalidDocument
		}
		result = append(result, child)
		data = rest
	}
	return result, nil
}
func tag(v asn1.RawValue, class, number int, compound bool) bool {
	return v.Class == class && v.Tag == number && v.IsCompound == compound
}
func oid(v asn1.RawValue) (asn1.ObjectIdentifier, error) {
	var o asn1.ObjectIdentifier
	rest, e := asn1.Unmarshal(v.FullBytes, &o)
	if e != nil || len(rest) != 0 {
		return nil, ErrInvalidDocument
	}
	return o, nil
}
func isOID(v asn1.RawValue, want asn1.ObjectIdentifier) bool {
	o, e := oid(v)
	return e == nil && o.Equal(want)
}
func versionOne(v asn1.RawValue) bool { return tag(v, 0, 2, false) && bytes.Equal(v.Bytes, []byte{1}) }
func ordered(vs []asn1.RawValue) bool {
	for i := 1; i < len(vs); i++ {
		if bytes.Compare(vs[i-1].FullBytes, vs[i].FullBytes) > 0 {
			return false
		}
	}
	return true
}
