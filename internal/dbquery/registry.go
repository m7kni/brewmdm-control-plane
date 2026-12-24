// Package dbquery contains only build-derived attribution for sqlc output and for
// constant SQL literals in handwritten Go, independent of store and telemetry.
// Runtime SQL is matched byte-for-byte, never parsed.
package dbquery

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"sync"
)

//go:generate go run ./cmd/gen -root ../.. -out queries_generated.go

// Metadata is emitted only from the generated, static query registry.
type Metadata struct {
	Name      string
	Operation string
}

// digest is the first 128 bits of the SHA-256 of an exact SQL string. The
// generator (cmd/gen) computes the same value; both tests pin one vector.
type digest struct{ hi, lo uint64 }

// hasher holds a SHA-256 state and a copy buffer, pooled so a lookup that misses
// the exact table allocates nothing once the pool is warm. The buffer is part of
// the pooled value because a slice passed to hash.Hash.Write escapes.
type hasher struct {
	h   hash.Hash
	buf [1024]byte
	sum [sha256.Size]byte
}

var hashers = sync.Pool{New: func() any { return &hasher{h: sha256.New()} }}

func statementDigest(sql string) digest {
	state := hashers.Get().(*hasher)
	state.h.Reset()
	for rest := sql; len(rest) > 0; {
		n := copy(state.buf[:], rest)
		state.h.Write(state.buf[:n])
		rest = rest[n:]
	}
	sum := state.h.Sum(state.sum[:0])
	key := digest{binary.BigEndian.Uint64(sum[0:8]), binary.BigEndian.Uint64(sum[8:16])}
	hashers.Put(state)
	return key
}

// Lookup does not accept a runtime SQL comment as metadata authority. An sqlc
// statement matches its executable constant byte for byte. Only after that
// misses is the statement hashed for the handwritten table: a handwritten
// statement is named <package>.<function> only when it is one string literal at
// its Query, QueryRow, Queue or Exec call, and the registry holds its digest, never its
// text. Concatenated or variable statements, altered generated statements and
// unknown operations share a fixed label.
func Lookup(sql string) Metadata {
	if metadata, ok := queries[sql]; ok {
		return metadata
	}
	if metadata, ok := handwritten[statementDigest(sql)]; ok {
		return metadata
	}
	return Metadata{Name: "unknown", Operation: "unknown"}
}
