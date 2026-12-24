package suppliedkey

import (
	"errors"

	"github.com/smallstep/pkcs7"
)

// ErrStructure means that a message is malformed, nested too deeply or made of
// too many elements.
var ErrStructure = errors.New("signed message structure is not supported")

// Parse reads a CMS message from a device. The CMS library puts no limit on the
// structure of a message and does far more work for a crowded or deeply nested
// one than its size suggests, so the structure is checked first, in one pass.
func Parse(raw []byte) (*pkcs7.PKCS7, error) {
	if err := checkStructure(raw, limits.MessageElements, limits.MessageDepth); err != nil {
		return nil, err
	}
	return pkcs7.Parse(raw)
}

// checkStructure walks the BER elements of raw as the CMS library does, so that
// what it counts is what the library will build. It is stricter in one respect:
// an element may not run past the end of the one that holds it. Bytes after the
// outermost element are left for the library, which does not walk them.
func checkStructure(raw []byte, elements, depth int) error {
	walk := structureWalk{raw: raw, elements: elements}
	_, err := walk.element(0, len(raw), depth)
	return err
}

type structureWalk struct {
	raw      []byte
	elements int
}

// element reads the element at start, which must finish by end, and answers
// where it finishes. depth is how many levels are left, this one included.
func (walk *structureWalk) element(start, end, depth int) (int, error) {
	walk.elements--
	if walk.elements < 0 || depth <= 0 || end-start < 2 {
		return 0, ErrStructure
	}
	identifier, at := walk.raw[start], start+1
	if identifier&0x1f == 0x1f {
		for at < end && walk.raw[at] >= 0x80 {
			at++
		}
		at++
	}
	if at >= end {
		return 0, ErrStructure
	}
	first, constructed := walk.raw[at], identifier&0x20 != 0
	at++
	if first == 0x80 {
		if !constructed {
			return 0, ErrStructure
		}
		return walk.indefinite(at, end, depth)
	}
	length := int(first)
	if first > 0x80 {
		octets := int(first & 0x7f)
		if octets > 4 || octets > end-at || walk.raw[at] == 0 {
			return 0, ErrStructure
		}
		length = 0
		for _, octet := range walk.raw[at : at+octets] {
			length = length<<8 | int(octet)
		}
		at += octets
	}
	if length < 0 || length > end-at {
		return 0, ErrStructure
	}
	finish := at + length
	for constructed && at < finish {
		var err error
		if at, err = walk.element(at, finish, depth-1); err != nil {
			return 0, err
		}
	}
	return finish, nil
}

// indefinite reads elements up to the two zero octets that end them. Like the
// library, it reads one element before it looks for the end.
func (walk *structureWalk) indefinite(at, end, depth int) (int, error) {
	for {
		var err error
		if at, err = walk.element(at, end, depth-1); err != nil {
			return 0, err
		}
		if end-at < 2 {
			return 0, ErrStructure
		}
		if walk.raw[at] == 0 && walk.raw[at+1] == 0 {
			return at + 2, nil
		}
	}
}
