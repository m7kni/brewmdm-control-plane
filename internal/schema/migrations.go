package schema

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
)

var (
	migrationName = regexp.MustCompile(`^([0-9]{3})_[a-z][a-z0-9_]*\.sql$`)
	digestValue   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fromHeader    = regexp.MustCompile(`^-- from-digest: ([0-9a-f]{64})$`)
	toHeader      = regexp.MustCompile(`^-- to-digest: ([0-9a-f]{64})$`)
	snapshotName  = regexp.MustCompile(`^[0-9a-f]{64}\.sql\.gz$`)
)

// Step is one immutable forward migration between two whole-schema digests.
// Digest covers the exact canonical file bytes: the three metadata headers and
// SQL together.
type Step struct {
	ID         string
	FromDigest string
	ToDigest   string
	SQL        []byte
	Digest     [sha256.Size]byte
}

// WithMigrations parses the canonical forward migration files and attaches
// their validated chain to source. The snapshots directory is an input to the
// generation gate, but snapshots are deliberately not part of Source.
func WithMigrations(source Source, files fs.FS) (Source, error) {
	base, err := cloneAndValidateSource(Source{SQL: source.SQL, Digest: source.Digest})
	if err != nil {
		return Source{}, err
	}
	if files == nil {
		return Source{}, errors.New("migration files are required")
	}
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return Source{}, fmt.Errorf("read migration files: %w", err)
	}
	fileNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			if entry.Name() != "snapshots" {
				return Source{}, fmt.Errorf("invalid migration directory %q", entry.Name())
			}
			if err := validateSnapshots(files); err != nil {
				return Source{}, err
			}
			continue
		}
		if entry.Name() == "embed.go" {
			continue
		}
		if !migrationName.MatchString(entry.Name()) {
			return Source{}, fmt.Errorf("invalid migration file %q", entry.Name())
		}
		fileNames = append(fileNames, entry.Name())
	}
	if len(fileNames) == 0 {
		return Source{}, errors.New("migration files contain no SQL steps")
	}
	sort.Slice(fileNames, func(i, j int) bool {
		left := migrationName.FindStringSubmatch(fileNames[i])[1]
		right := migrationName.FindStringSubmatch(fileNames[j])[1]
		if left != right {
			return left < right
		}
		return fileNames[i] < fileNames[j]
	})

	steps := make([]Step, 0, len(fileNames))
	for _, name := range fileNames {
		content, err := fs.ReadFile(files, name)
		if err != nil {
			return Source{}, fmt.Errorf("read migration file %q: %w", name, err)
		}
		step, err := parseMigrationFile(name, content)
		if err != nil {
			return Source{}, err
		}
		steps = append(steps, step)
	}
	base.Steps = steps
	validated, err := cloneAndValidateSource(base)
	if err != nil {
		return Source{}, err
	}
	return validated, nil
}

func validateSnapshots(files fs.FS) error {
	entries, err := fs.ReadDir(files, "snapshots")
	if err != nil {
		return fmt.Errorf("read migration snapshots: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !snapshotName.MatchString(entry.Name()) {
			return fmt.Errorf("invalid migration snapshot %q", path.Join("snapshots", entry.Name()))
		}
	}
	return nil
}

func parseMigrationFile(name string, content []byte) (Step, error) {
	match := migrationName.FindStringSubmatch(name)
	if match == nil {
		return Step{}, fmt.Errorf("invalid migration file %q", name)
	}
	id := match[1]
	rest := content
	line, rest, ok := takeLine(rest)
	if !ok || line != "-- brewmdm-migration: "+id {
		return Step{}, fmt.Errorf("migration %q has a non-canonical id header", name)
	}
	line, rest, ok = takeLine(rest)
	fromMatch := fromHeader.FindStringSubmatch(line)
	if !ok || fromMatch == nil {
		return Step{}, fmt.Errorf("migration %q has a non-canonical from-digest header", name)
	}
	line, rest, ok = takeLine(rest)
	toMatch := toHeader.FindStringSubmatch(line)
	if !ok || toMatch == nil {
		return Step{}, fmt.Errorf("migration %q has a non-canonical to-digest header", name)
	}
	if len(bytes.TrimSpace(rest)) == 0 {
		return Step{}, fmt.Errorf("migration %q has empty SQL", name)
	}
	return Step{
		ID:         id,
		FromDigest: fromMatch[1],
		ToDigest:   toMatch[1],
		SQL:        append([]byte(nil), rest...),
		Digest:     sha256.Sum256(content),
	}, nil
}

func takeLine(content []byte) (line string, rest []byte, ok bool) {
	index := bytes.IndexByte(content, '\n')
	if index < 0 {
		return "", nil, false
	}
	return string(content[:index]), content[index+1:], true
}

func cloneAndValidateSource(source Source) (Source, error) {
	clone := Source{
		SQL:    append([]byte(nil), source.SQL...),
		Digest: source.Digest,
	}
	if source.Steps != nil {
		clone.Steps = make([]Step, len(source.Steps))
		for index, step := range source.Steps {
			clone.Steps[index] = step
			clone.Steps[index].SQL = append([]byte(nil), step.SQL...)
		}
	}
	if len(clone.SQL) == 0 {
		return Source{}, errors.New("schema source SQL is required")
	}
	expectedDigest := sha256.Sum256(clone.SQL)
	if clone.Digest != expectedDigest {
		return Source{}, fmt.Errorf("%w: schema SQL digest does not match source", ErrSchemaMismatch)
	}
	if clone.Steps == nil {
		return clone, nil
	}
	if err := validateSteps(clone.Digest, clone.Steps); err != nil {
		return Source{}, err
	}
	return clone, nil
}

func validateSteps(sourceDigest [sha256.Size]byte, steps []Step) error {
	if len(steps) == 0 {
		return errors.New("migration chain contains no steps")
	}
	seenNodes := make(map[string]struct{}, len(steps)*2)
	previous := ""
	for index, step := range steps {
		wantID := fmt.Sprintf("%03d", index+1)
		if step.ID != wantID {
			return fmt.Errorf("migration chain id %q is not contiguous; want %s", step.ID, wantID)
		}
		if !digestValue.MatchString(step.FromDigest) || !digestValue.MatchString(step.ToDigest) {
			return fmt.Errorf("migration %s has invalid digest metadata", step.ID)
		}
		if step.FromDigest == step.ToDigest {
			return fmt.Errorf("migration %s does not advance the schema digest", step.ID)
		}
		if index > 0 && step.FromDigest != previous {
			return fmt.Errorf("migration %s forks or leaves a gap after %s", step.ID, previous)
		}
		if index == 0 {
			seenNodes[step.FromDigest] = struct{}{}
		}
		if _, exists := seenNodes[step.ToDigest]; exists {
			return fmt.Errorf("migration %s cycles or repeats schema digest %s", step.ID, step.ToDigest)
		}
		seenNodes[step.ToDigest] = struct{}{}
		if len(bytes.TrimSpace(step.SQL)) == 0 {
			return fmt.Errorf("migration %s has empty SQL", step.ID)
		}
		if step.Digest != sha256.Sum256(canonicalStepBytes(step)) {
			return fmt.Errorf("migration %s content digest does not match canonical bytes", step.ID)
		}
		previous = step.ToDigest
	}
	if previous != hex.EncodeToString(sourceDigest[:]) {
		return fmt.Errorf("migration chain ends at %s, want source digest %s", previous, hex.EncodeToString(sourceDigest[:]))
	}
	return nil
}

func canonicalStepBytes(step Step) []byte {
	return []byte(fmt.Sprintf(
		"-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n",
		step.ID, step.FromDigest, step.ToDigest,
	) + string(step.SQL))
}
