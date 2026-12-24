package authenticatemessage

import (
	"bytes"
	"encoding/binary"
	"math"
	"sort"
	"unicode/utf16"
)

type binaryNode struct {
	scalar
	refs  []int
	keyID int
}

// Binary plists are graphs, not trees. Parse each distinct wire offset once,
// retain references (never recursively expand them), and check cycles with an
// explicit DFS stack. Object spans end at the next distinct offset, preventing
// overlapping object interpretations from amplifying work/storage. Aliased
// offsets and shared acyclic objects remain supported. All storage is derived
// from bytes physically present in the bounded input, not guessed limits.
func decodeBinary(body []byte) (map[string]scalar, error) {
	const headerBytes = 8
	const trailerBytes = 32
	if len(body) < headerBytes+trailerBytes || !bytes.Equal(body[:headerBytes], []byte("bplist00")) {
		return nil, ErrInvalid
	}
	trailer := body[len(body)-trailerBytes:]
	offsetWidth, refWidth := int(trailer[6]), int(trailer[7])
	if offsetWidth < 1 || offsetWidth > 8 || refWidth < 1 || refWidth > 8 {
		return nil, ErrInvalid
	}
	count := binary.BigEndian.Uint64(trailer[8:16])
	root := binary.BigEndian.Uint64(trailer[16:24])
	table := binary.BigEndian.Uint64(trailer[24:])
	// Representation checks only: the wire table/count must fit a Go slice
	// index. Physical input bounds below remain the admission limit.
	if table > math.MaxInt || count > math.MaxInt {
		return nil, ErrInvalid
	}
	if table < headerBytes || table > uint64(len(body))-trailerBytes || count == 0 || root >= count || count > table-headerBytes || count > (uint64(len(body))-trailerBytes-table)/uint64(offsetWidth) {
		return nil, ErrInvalid
	}
	offsets := make([]int, int(count))
	for i := range offsets {
		at := int(table) + i*offsetWidth
		off := wireUint(body[at : at+offsetWidth])
		if off > math.MaxInt || off < headerBytes || off >= table {
			return nil, ErrInvalid
		}
		offsets[i] = int(off)
	}
	unique := append([]int(nil), offsets...)
	sort.Ints(unique)
	n := 0
	for _, off := range unique {
		if n == 0 || unique[n-1] != off {
			unique[n] = off
			n++
		}
	}
	unique = unique[:n]
	byOffset := make(map[int]int, len(unique))
	for i, off := range unique {
		byOffset[off] = i
	}
	ids := make([]int, len(offsets))
	for i, off := range offsets {
		ids[i] = byOffset[off]
	}
	nodes := make([]binaryNode, len(unique))
	for i, off := range unique {
		end := int(table)
		if i+1 < len(unique) {
			end = unique[i+1]
		}
		node, err := readBinaryNode(body[off:end], refWidth, ids)
		if err != nil {
			return nil, err
		}
		nodes[i] = node
	}
	// Intern dictionary-key equality once per physical string, so a long shared
	// key in many dictionaries cannot cause repeated byte hashing per reference.
	stringsSeen := make(map[string]int)
	for i := range nodes {
		if nodes[i].kind == "string" {
			keyID, ok := stringsSeen[nodes[i].text]
			if !ok {
				keyID = len(stringsSeen)
				stringsSeen[nodes[i].text] = keyID
			}
			nodes[i].keyID = keyID
		}
	}
	for _, node := range nodes {
		if node.kind != "dict" {
			continue
		}
		seen := make(map[int]struct{}, len(node.refs)/2)
		for _, key := range node.refs[:len(node.refs)/2] {
			if nodes[key].kind != "string" {
				return nil, ErrInvalid
			}
			if _, exists := seen[nodes[key].keyID]; exists {
				return nil, ErrInvalid
			}
			seen[nodes[key].keyID] = struct{}{}
		}
	}
	if !acyclic(nodes) {
		return nil, ErrInvalid
	}
	if root > math.MaxInt {
		return nil, ErrInvalid
	}
	top := nodes[ids[int(root)]]
	if top.kind != "dict" {
		return nil, ErrInvalid
	}
	fields := make(map[string]scalar)
	for i, key := range top.refs[:len(top.refs)/2] {
		fields[nodes[key].text] = nodes[top.refs[len(top.refs)/2+i]].scalar
	}
	return fields, nil
}

func wireUint(b []byte) uint64 {
	var n uint64
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	return n
}

func readBinaryNode(b []byte, refWidth int, ids []int) (binaryNode, error) {
	node := binaryNode{}
	if len(b) == 0 || refWidth < 1 || refWidth > 8 {
		return node, ErrInvalid
	}
	marker := b[0]
	b = b[1:]
	tag, info := marker>>4, marker&15
	switch tag {
	case 0:
		switch info {
		case 0:
			node.kind = "null"
		case 8, 9:
			node.kind = "bool"
		default:
			return node, ErrInvalid
		}
	case 1:
		if info > 4 || len(b) < 1<<info {
			return node, ErrInvalid
		}
		node.kind = "integer"
	case 2:
		if (info != 2 && info != 3) || len(b) < 1<<info {
			return node, ErrInvalid
		}
		node.kind = "real"
	case 3:
		if info != 3 || len(b) < 8 {
			return node, ErrInvalid
		}
		node.kind = "date"
	case 8:
		if info > 7 || len(b) < int(info)+1 {
			return node, ErrInvalid
		}
		node.kind = "uid"
	case 4, 5, 6, 10, 12, 13:
		count := uint64(info)
		if info == 15 {
			if len(b) == 0 || b[0]>>4 != 1 || b[0]&15 > 3 {
				return node, ErrInvalid
			}
			width := 1 << (b[0] & 15)
			b = b[1:]
			if len(b) < width {
				return node, ErrInvalid
			}
			count = wireUint(b[:width])
			b = b[width:]
		}
		unit := 1
		switch tag {
		case 6:
			unit = 2
		case 10, 12:
			unit = refWidth
		case 13:
			unit = 2 * refWidth
		}
		if count > uint64(len(b))/uint64(unit) {
			return node, ErrInvalid
		}
		switch tag {
		case 4:
			node.kind = "data"
		case 5:
			node.kind = "string"
			data := b[:int(count)]
			for _, ch := range data {
				if ch > 127 {
					return node, ErrInvalid
				}
			}
			node.text = string(data)
		case 6:
			node.kind = "string"
			words := make([]uint16, int(count))
			for i := range words {
				words[i] = binary.BigEndian.Uint16(b[i*2 : i*2+2])
			}
			// Reject ill-formed UTF-16 instead of replacing it with an aliasing rune.
			for i := 0; i < len(words); i++ {
				w := words[i]
				if w >= 0xd800 && w <= 0xdbff {
					if i+1 == len(words) || words[i+1] < 0xdc00 || words[i+1] > 0xdfff {
						return node, ErrInvalid
					}
					i++
				} else if w >= 0xdc00 && w <= 0xdfff {
					return node, ErrInvalid
				}
			}
			node.text = string(utf16.Decode(words))
		case 10, 12, 13:
			node.kind = "array"
			references := int(count)
			if tag == 13 {
				node.kind = "dict"
				references *= 2
			}
			node.refs = make([]int, references)
			for i := range node.refs {
				ref := wireUint(b[i*refWidth : (i+1)*refWidth])
				if ref > math.MaxInt || ref >= uint64(len(ids)) {
					return node, ErrInvalid
				}
				node.refs[i] = ids[int(ref)]
			}
		}
	default:
		return node, ErrInvalid
	}
	return node, nil
}

func acyclic(nodes []binaryNode) bool {
	type frame struct{ id, next int }
	state := make([]byte, len(nodes))
	var stack []frame
	for start := range nodes {
		if state[start] != 0 {
			continue
		}
		state[start] = 1
		stack = append(stack, frame{id: start})
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.next == len(nodes[top.id].refs) {
				state[top.id] = 2
				stack = stack[:len(stack)-1]
				continue
			}
			child := nodes[top.id].refs[top.next]
			top.next++
			if state[child] == 1 {
				return false
			}
			if state[child] == 0 {
				state[child] = 1
				stack = append(stack, frame{id: child})
			}
		}
	}
	return true
}
