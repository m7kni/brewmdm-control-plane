// Package schema owns deterministic schema source construction and pre-v1
// digest enforcement.
package schema

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var fragmentName = regexp.MustCompile(`^(?:[0-9]{2,3}|[0-9]{12})_[a-z][a-z0-9_]*\.sql$`)

type Source struct {
	SQL    []byte
	Digest [sha256.Size]byte
	Steps  []Step
}

func (source Source) HexDigest() string { return hex.EncodeToString(source.Digest[:]) }

func (source Source) MatchesDigest(expected []byte) bool {
	return len(expected) == len(source.Digest) && subtle.ConstantTimeCompare(source.Digest[:], expected) == 1
}

// Build concatenates root schema fragments by ordinal, then filename. Current
// catalogs use 12-digit prefixes; legacy catalogs remain valid for historical
// reconstruction. Mixing the formats is refused. The exact executable bytes,
// including name headers, are the digest input.
func Build(files fs.FS) (Source, error) {
	return build(files, true)
}

// BuildSQLOnly ignores the embedded digest sidecar while applying the same
// strict fragment rules. It exists only for the db/schema embed package.
func BuildSQLOnly(files fs.FS) (Source, error) {
	return build(files, false)
}

func build(files fs.FS, rejectNonSQL bool) (Source, error) {
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return Source{}, fmt.Errorf("read schema fragments: %w", err)
	}
	names := make([]string, 0, len(entries))
	ordinals := make(map[string]uint64, len(entries))
	var prefixWidth int
	for _, entry := range entries {
		if !rejectNonSQL && entry.Name() == "schema.sha256" {
			continue
		}
		if entry.IsDir() || !fragmentName.MatchString(entry.Name()) {
			return Source{}, fmt.Errorf("invalid schema fragment %q", entry.Name())
		}
		prefix := strings.SplitN(entry.Name(), "_", 2)[0]
		canonical := len(prefix) == 12
		if prefixWidth != 0 && (prefixWidth == 12) != canonical {
			return Source{}, fmt.Errorf("mixed legacy and canonical schema fragments")
		}
		prefixWidth = len(prefix)
		ordinal, err := strconv.ParseUint(prefix, 10, 64)
		if err != nil {
			return Source{}, fmt.Errorf("parse schema fragment ordinal %q: %w", entry.Name(), err)
		}
		ordinals[entry.Name()] = ordinal
		names = append(names, entry.Name())
	}
	sort.Slice(names, func(i, j int) bool {
		left := ordinals[names[i]]
		right := ordinals[names[j]]
		if left != right {
			return left < right
		}
		return names[i] < names[j]
	})
	if len(names) == 0 {
		return Source{}, fmt.Errorf("schema has no fragments")
	}

	var executable bytes.Buffer
	for _, name := range names {
		if path.Dir(name) != "." {
			return Source{}, fmt.Errorf("nested schema fragment %q", name)
		}
		content, err := fs.ReadFile(files, name)
		if err != nil {
			return Source{}, fmt.Errorf("read schema fragment %q: %w", name, err)
		}
		fmt.Fprintf(&executable, "-- brewmdm-schema-fragment: %s\n", name)
		executable.Write(content)
		if len(content) == 0 || content[len(content)-1] != '\n' {
			executable.WriteByte('\n')
		}
	}
	sql := executable.Bytes()
	return Source{SQL: append([]byte(nil), sql...), Digest: sha256.Sum256(sql)}, nil
}
