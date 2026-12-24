package machineinfo

// Apple devices send ADE MachineInfo as BER: the SignedData wrappers use
// indefinite lengths and the attached content is a constructed OCTET STRING.
// normaliseBER rewrites exactly those two constructs to DER and copies every
// definite-length element byte for byte, without descending into it. Any other
// BER (a definite element hiding indefinite children, a definite constructed
// OCTET STRING, non-minimal lengths) is left in place for walkDER to refuse.
//
// It runs in two passes over the unauthenticated body: the first measures the
// output without allocating, the second writes into one buffer of exactly that
// size, so a request never costs more than about its own length again.
//
// The CMS evidence digest hashes the original wire bytes. Several BER encodings
// normalise to the same signed document, so that digest identifies the bytes
// received, never the signed content, and must not become a replay key.

// maxIndefiniteDepth bounds indefinite nesting. An iPhone sends six levels:
// ContentInfo, [0], SignedData, encapContentInfo, [0] and the OCTET STRING.
const maxIndefiniteDepth = 8

// Each indefinite element trades a 2-byte header and a 2-byte EOC for a
// definite header of at most 5 bytes (lengths are capped below 16 MiB).
const berGrowthSlack = maxIndefiniteDepth

func normaliseBER(raw []byte, b budgets) ([]byte, error) {
	measure := &berNormaliser{limits: b}
	size, used, e := measure.element(raw, 0, 0, nil)
	if e != nil {
		return nil, e
	}
	if used != len(raw) || size > len(raw)+berGrowthSlack {
		return nil, ErrInvalidDocument
	}
	out := make([]byte, 0, size)
	write := &berNormaliser{limits: b}
	if _, _, e = write.element(raw, 0, 0, &out); e != nil || len(out) != size {
		return nil, ErrInvalidDocument
	}
	return out, nil
}

type berNormaliser struct {
	limits   budgets
	elements int
}

// element returns the normalised size of the element at the start of in and
// the input bytes it consumed. With out set, it also appends the element.
func (n *berNormaliser) element(in []byte, depth, indefinite int, out *[]byte) (int, int, error) {
	n.elements++
	if depth > n.limits.DERDepth || n.elements > n.limits.DERElements {
		return 0, 0, errBudget()
	}
	if len(in) < 2 || in[0]&0x1f == 0x1f {
		return 0, 0, ErrInvalidDocument // high-tag-number form never appears here
	}
	identifier := in[0]
	if in[1] != 0x80 {
		length, header, ok := definiteLength(in)
		if !ok || length > len(in)-header {
			return 0, 0, ErrInvalidDocument
		}
		if out != nil {
			*out = append(*out, in[:header+length]...)
		}
		return header + length, header + length, nil
	}
	if identifier&0x20 == 0 {
		return 0, 0, ErrInvalidDocument // indefinite length is constructed-only
	}
	if indefinite >= maxIndefiniteDepth {
		return 0, 0, ErrUnsupported
	}
	octets := identifier == 0x24
	if octets {
		identifier = 0x04
	}
	// The body length is needed before the header, so measure first even
	// when writing; the measuring pass allocates nothing.
	body, used, e := n.children(in, depth, indefinite, octets, nil)
	if e != nil {
		return 0, 0, e
	}
	header := encodeHeader(identifier, body)
	if out != nil {
		*out = append(*out, header...)
		if _, _, e = (&berNormaliser{limits: n.limits}).children(in, depth, indefinite, octets, out); e != nil {
			return 0, 0, e
		}
	}
	return len(header) + body, used, nil
}

// children walks an indefinite element's contents up to its EOC and returns
// the normalised body size and the input consumed, header and EOC included.
func (n *berNormaliser) children(in []byte, depth, indefinite int, octets bool, out *[]byte) (int, int, error) {
	body, pos := 0, 2
	for {
		if len(in)-pos < 2 {
			return 0, 0, ErrInvalidDocument
		}
		if in[pos] == 0 && in[pos+1] == 0 {
			return body, pos + 2, nil
		}
		if octets {
			// A chunk of a constructed OCTET STRING: only definite primitive
			// OCTET STRINGs, whose contents are concatenated.
			if in[pos] != 0x04 || in[pos+1] == 0x80 {
				return 0, 0, ErrInvalidDocument
			}
			n.elements++
			if n.elements > n.limits.DERElements {
				return 0, 0, errBudget()
			}
			length, header, ok := definiteLength(in[pos:])
			if !ok || length > len(in)-pos-header {
				return 0, 0, ErrInvalidDocument
			}
			if out != nil {
				*out = append(*out, in[pos+header:pos+header+length]...)
			}
			body += length
			pos += header + length
			continue
		}
		size, used, e := n.element(in[pos:], depth+1, indefinite+1, out)
		if e != nil {
			return 0, 0, e
		}
		body += size
		pos += used
	}
}

// definiteLength reads a definite length of at most three length octets, so
// the value always fits an int on every platform.
func definiteLength(in []byte) (int, int, bool) {
	if len(in) < 2 {
		return 0, 0, false
	}
	first := int(in[1])
	if first < 0x80 {
		return first, 2, true
	}
	count := first & 0x7f
	if count == 0 || count > 3 || len(in) < 2+count {
		return 0, 0, false
	}
	length := 0
	for _, b := range in[2 : 2+count] {
		length = length<<8 | int(b)
	}
	return length, 2 + count, true
}

func encodeHeader(identifier byte, length int) []byte {
	if length >= 0 && length < 0x80 {
		return []byte{identifier, byte(length)}
	}
	var digits []byte
	for v := length; v > 0; v >>= 8 {
		digits = append([]byte{byte(v & 0xff)}, digits...)
	}
	header := []byte{identifier, 0x80}
	for range digits {
		header[1]++
	}
	return append(header, digits...)
}
