// Command migrationcheck verifies that each schema digest transition carries one
// immutable, forward migration and its exact prior-schema snapshot.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

const (
	schemaRoot       = "db/schema"
	schemaDigestPath = "db/schema/schema.sha256"
	migrationRoot    = "db/migrations"
	snapshotRoot     = "db/migrations/snapshots"
)

func main() {
	repository := flag.String("repo", ".", "repository root (defaults to the current directory)")
	flag.Parse()

	if err := checkRepository(*repository); err != nil {
		fmt.Fprintln(os.Stderr, "migrationcheck:", err)
		os.Exit(1)
	}
}

type treeState struct {
	files  map[string][]byte
	source appschema.Source
}

func checkRepository(repository string) error {
	root, err := filepath.Abs(repository)
	if err != nil {
		return fmt.Errorf("resolve repository root: %w", err)
	}
	if _, err := gitOutput(root, "rev-parse", "--show-toplevel"); err != nil {
		return fmt.Errorf("repository root is not a Git checkout: %w", err)
	}
	if err := rejectUntrackedSQL(root); err != nil {
		return err
	}
	if err := requireWorktreeIndexAgreement(root); err != nil {
		return err
	}

	head, err := loadCommitTree(root, "HEAD")
	if err != nil {
		return fmt.Errorf("read HEAD schema candidate: %w", err)
	}
	candidate, err := loadIndexTree(root)
	if err != nil {
		return fmt.Errorf("read index schema candidate: %w", err)
	}

	if equalInputFiles(head.files, candidate.files) {
		parent, parentErr := firstParent(root)
		if parentErr != nil {
			return fmt.Errorf("clean schema surface requires HEAD's first parent: %w", parentErr)
		}
		previous, previousErr := loadCommitTree(root, parent)
		if previousErr != nil {
			return fmt.Errorf("read first-parent schema candidate: %w", previousErr)
		}
		candidate = head
		if len(addedInputFiles(previous.files, candidate.files, isMigrationSQL)) > 1 {
			parents, err := gitOutput(root, "show", "-s", "--format=%P", "HEAD")
			if err != nil {
				return fmt.Errorf("read HEAD parents: %w", err)
			}
			parentRevisions := strings.Fields(string(parents))
			if len(parentRevisions) > 1 {
				// Inputs already committed on any merged branch are immutable too.
				for _, revision := range parentRevisions[1:] {
					mergedParent, err := loadCommitTree(root, revision)
					if err != nil {
						return fmt.Errorf("read merged-parent schema candidate: %w", err)
					}
					if err := compareImmutableMigrationInputs(mergedParent, candidate); err != nil {
						return fmt.Errorf("merged parent %s: %w", revision, err)
					}
				}
				return validateMergeTransition(previous, candidate)
			}
		}
		return validateTransition(previous, candidate)
	}

	return validateTransition(head, candidate)
}

func rejectUntrackedSQL(root string) error {
	queries := [][]string{
		{"ls-files", "--others", "--exclude-standard", "-z", "--", schemaRoot, migrationRoot},
		{"ls-files", "--others", "--ignored", "--exclude-standard", "-z", "--", schemaRoot, migrationRoot},
	}
	seen := make(map[string]struct{})
	for _, query := range queries {
		output, err := gitOutput(root, query...)
		if err != nil {
			return fmt.Errorf("inspect untracked SQL inputs: %w", err)
		}
		for _, candidate := range nulSeparated(output) {
			if !sqlUnderManagedRoot(candidate) {
				continue
			}
			if _, ok := seen[candidate]; ok {
				continue
			}
			seen[candidate] = struct{}{}
			return fmt.Errorf("untracked or ignored SQL input %q; stage or remove it before running migrationcheck", candidate)
		}
	}
	return nil
}

func requireWorktreeIndexAgreement(root string) error {
	index, err := loadIndexInputs(root)
	if err != nil {
		return fmt.Errorf("read index migration inputs: %w", err)
	}
	worktree, err := loadWorktreeInputs(root)
	if err != nil {
		return fmt.Errorf("read worktree migration inputs: %w", err)
	}

	for _, filename := range sortedUnion(index, worktree) {
		indexed, indexedOK := index[filename]
		working, workingOK := worktree[filename]
		if !indexedOK || !workingOK {
			return fmt.Errorf("schema/migration/snapshot worktree/index drift at %q", filename)
		}
		if !bytes.Equal(indexed, working) {
			return fmt.Errorf("schema/migration/snapshot worktree/index drift at %q", filename)
		}
	}
	return nil
}

func loadIndexInputs(root string) (map[string][]byte, error) {
	paths, err := gitPaths(root, "ls-files", "--cached", "-z", "--", schemaRoot, migrationRoot)
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte)
	for _, filename := range paths {
		if !isTreeInput(filename) {
			continue
		}
		contents, err := gitBlob(root, ":"+filename)
		if err != nil {
			return nil, fmt.Errorf("read index path %q: %w", filename, err)
		}
		files[filename] = contents
	}
	return files, nil
}

func loadWorktreeInputs(root string) (map[string][]byte, error) {
	confined, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open repository root: %w", err)
	}
	defer func() { _ = confined.Close() }()
	files := make(map[string][]byte)
	for _, directory := range []string{schemaRoot, migrationRoot} {
		absolute := filepath.Join(root, filepath.FromSlash(directory))
		err := filepath.WalkDir(absolute, func(filename string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				if errors.Is(walkErr, os.ErrNotExist) {
					return filepath.SkipDir
				}
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			relative, err := filepath.Rel(root, filename)
			if err != nil {
				return fmt.Errorf("resolve worktree path: %w", err)
			}
			relative = filepath.ToSlash(relative)
			if !isTreeInput(relative) {
				return nil
			}
			input, err := confined.Open(relative)
			if err != nil {
				return fmt.Errorf("open worktree path %q: %w", relative, err)
			}
			contents, readErr := io.ReadAll(input)
			closeErr := input.Close()
			if err := errors.Join(readErr, closeErr); err != nil {
				return fmt.Errorf("read worktree path %q: %w", relative, err)
			}
			files[relative] = contents
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

func loadCommitTree(root, revision string) (treeState, error) {
	paths, err := gitPaths(root, "ls-tree", "-r", "-z", "--name-only", revision, "--", schemaRoot, migrationRoot)
	if err != nil {
		return treeState{}, err
	}
	files, err := readGitTreeFiles(root, revision, paths)
	if err != nil {
		return treeState{}, err
	}
	return buildTreeState(files)
}

func loadIndexTree(root string) (treeState, error) {
	paths, err := gitPaths(root, "ls-files", "--cached", "-z", "--", schemaRoot, migrationRoot)
	if err != nil {
		return treeState{}, err
	}
	files, err := readIndexFiles(root, paths)
	if err != nil {
		return treeState{}, err
	}
	return buildTreeState(files)
}

func readGitTreeFiles(root, revision string, paths []string) (map[string][]byte, error) {
	files := make(map[string][]byte)
	for _, filename := range paths {
		if !isTreeInput(filename) {
			continue
		}
		contents, err := gitBlob(root, revision+":"+filename)
		if err != nil {
			return nil, fmt.Errorf("read %s path %q: %w", revision, filename, err)
		}
		files[filename] = contents
	}
	return files, nil
}

func readIndexFiles(root string, paths []string) (map[string][]byte, error) {
	files := make(map[string][]byte)
	for _, filename := range paths {
		if !isTreeInput(filename) {
			continue
		}
		contents, err := gitBlob(root, ":"+filename)
		if err != nil {
			return nil, fmt.Errorf("read index path %q: %w", filename, err)
		}
		files[filename] = contents
	}
	return files, nil
}

func buildTreeState(files map[string][]byte) (treeState, error) {
	if err := validateInputPaths(files); err != nil {
		return treeState{}, err
	}

	source, err := buildSchemaSource(files)
	if err != nil {
		return treeState{}, fmt.Errorf("build schema executable bytes: %w", err)
	}
	expectedDigest, err := parseDigestFile(files[schemaDigestPath])
	if err != nil {
		return treeState{}, fmt.Errorf("read %s: %w", schemaDigestPath, err)
	}
	if source.HexDigest() != expectedDigest {
		return treeState{}, fmt.Errorf("schema sidecar digest %s does not match Build digest %s", expectedDigest, source.HexDigest())
	}

	migrationFiles := make(fstest.MapFS)
	for filename, contents := range files {
		switch {
		case isMigrationSQL(filename):
			migrationFiles[path.Base(filename)] = &fstest.MapFile{Data: append([]byte(nil), contents...)}
		case isSnapshot(filename):
			migrationFiles[path.Join("snapshots", path.Base(filename))] = &fstest.MapFile{Data: append([]byte(nil), contents...)}
		}
	}
	withMigrations := source
	if len(migrationFiles) != 0 {
		withMigrations, err = appschema.WithMigrations(source, migrationFiles)
		if err != nil {
			return treeState{}, fmt.Errorf("validate migration chain: %w", err)
		}
	}
	state := treeState{files: cloneFiles(files), source: withMigrations}
	if err := validateChain(state); err != nil {
		return treeState{}, err
	}
	return state, nil
}

func buildSchemaSource(files map[string][]byte) (appschema.Source, error) {
	schemaFiles := make(fstest.MapFS)
	for filename, contents := range files {
		if isSchemaSQL(filename) {
			schemaFiles[path.Base(filename)] = &fstest.MapFile{Data: append([]byte(nil), contents...)}
		}
	}
	return appschema.Build(schemaFiles)
}

func validateInputPaths(files map[string][]byte) error {
	for filename := range files {
		switch {
		case filename == schemaDigestPath:
			continue
		case strings.HasPrefix(filename, schemaRoot+"/") && strings.HasSuffix(filename, ".sql"):
			if strings.Contains(strings.TrimPrefix(filename, schemaRoot+"/"), "/") {
				return fmt.Errorf("schema SQL input must be directly under %s: %q", schemaRoot, filename)
			}
		case strings.HasPrefix(filename, schemaRoot+"/"):
			return fmt.Errorf("invalid schema input path %q", filename)
		case strings.HasPrefix(filename, migrationRoot+"/") && strings.HasSuffix(filename, ".sql"):
			if !isMigrationSQL(filename) {
				return fmt.Errorf("migration SQL input must be directly under %s: %q", migrationRoot, filename)
			}
		case strings.HasPrefix(filename, snapshotRoot+"/"):
			if !isSnapshot(filename) {
				return fmt.Errorf("migration snapshot input must be directly under %s: %q", snapshotRoot, filename)
			}
		case filename == migrationRoot+"/embed.go":
			continue
		case strings.HasPrefix(filename, migrationRoot+"/"):
			return fmt.Errorf("invalid migration input path %q", filename)
		}
	}
	return nil
}

func validateChain(state treeState) error {
	stepFiles := migrationStepFiles(state.files)
	snapshotFiles := migrationSnapshotFiles(state.files)
	steps := state.source.Steps
	if len(steps) != len(stepFiles) {
		return fmt.Errorf("migration chain has %d parsed steps but %d step files", len(steps), len(stepFiles))
	}
	if len(steps) == 0 {
		if len(snapshotFiles) != 0 {
			return errors.New("migration snapshots exist without migration steps")
		}
		return nil
	}

	seenNodes := make(map[string]struct{}, len(steps)+1)
	var previousTo string
	expectedSnapshots := make(map[string]struct{}, len(steps))
	for index, step := range steps {
		expectedID := fmt.Sprintf("%03d", index+1)
		if step.ID != expectedID {
			return fmt.Errorf("migration chain id %q is not contiguous; expected %q", step.ID, expectedID)
		}
		if !validDigest(step.FromDigest) || !validDigest(step.ToDigest) {
			return fmt.Errorf("migration %s has invalid from/to digest", step.ID)
		}
		if step.FromDigest == step.ToDigest {
			return fmt.Errorf("migration %s has identical from and to digests", step.ID)
		}
		if index == 0 {
			seenNodes[step.FromDigest] = struct{}{}
		} else if step.FromDigest != previousTo {
			return fmt.Errorf("migration %s forks the chain: from digest %s follows %s", step.ID, step.FromDigest, previousTo)
		}
		if _, exists := seenNodes[step.ToDigest]; exists {
			return fmt.Errorf("migration %s repeats chain node %s", step.ID, step.ToDigest)
		}
		seenNodes[step.ToDigest] = struct{}{}
		previousTo = step.ToDigest

		filename, contents, err := stepFileForID(stepFiles, step.ID)
		if err != nil {
			return err
		}
		contentDigest := sha256.Sum256(contents)
		if !bytes.Equal(contentDigest[:], step.Digest[:]) {
			return fmt.Errorf("migration %s content digest does not match %q", step.ID, filename)
		}
		if len(bytes.TrimSpace(step.SQL)) == 0 {
			return fmt.Errorf("migration %s has empty forward SQL", step.ID)
		}

		snapshotName := snapshotRoot + "/" + step.FromDigest + ".sql.gz"
		snapshot, ok := snapshotFiles[snapshotName]
		if !ok {
			return fmt.Errorf("migration %s is missing snapshot %q", step.ID, snapshotName)
		}
		expanded, err := expandSnapshot(snapshot)
		if err != nil {
			return fmt.Errorf("read migration %s snapshot: %w", step.ID, err)
		}
		snapshotDigest := sha256.Sum256(expanded)
		if hex.EncodeToString(snapshotDigest[:]) != step.FromDigest {
			return fmt.Errorf("migration %s snapshot digest does not match from digest %s", step.ID, step.FromDigest)
		}
		expectedSnapshots[snapshotName] = struct{}{}
	}
	if previousTo != state.source.HexDigest() {
		return fmt.Errorf("migration chain ends at %s, current schema is %s", previousTo, state.source.HexDigest())
	}
	for filename := range snapshotFiles {
		if _, ok := expectedSnapshots[filename]; !ok {
			return fmt.Errorf("migration snapshot %q is not a chain predecessor", filename)
		}
	}
	return nil
}

// validateMergeTransition reconstructs a batch only from ordered additions of
// canonical fragments. Existing fragments and ledger inputs remain immutable.
// Only immediate merge parents are needed (CI uses a shallow checkout), and
// snapshots are evidence to compare, never source from which to invent a schema.
// Each reconstructed transition still passes the single-step validator.
func validateMergeTransition(previous, candidate treeState) error {
	if err := compareImmutableMigrationInputs(previous, candidate); err != nil {
		return err
	}
	for filename, contents := range previous.files {
		if !isSchemaSQL(filename) {
			continue
		}
		candidateBytes, ok := candidate.files[filename]
		if !ok || !bytes.Equal(contents, candidateBytes) {
			return fmt.Errorf("batched merge changed or deleted prior schema fragment %q", filename)
		}
	}
	addedFragments := addedInputFiles(previous.files, candidate.files, isSchemaSQL)
	for _, filename := range addedFragments {
		// Build already validates the full name. Fixed-width ordinals make the
		// filename ordering here identical to canonical Build ordering.
		prefix, _, _ := strings.Cut(path.Base(filename), "_")
		if len(prefix) != 12 {
			return fmt.Errorf("batched merge requires canonical schema fragment names: %q", filename)
		}
	}

	files := cloneFiles(previous.files)
	current := previous
	for _, filename := range addedFragments {
		files[filename] = candidate.files[filename]
		source, err := buildSchemaSource(files)
		if err != nil {
			return fmt.Errorf("build merge intermediate: %w", err)
		}
		stepIndex := len(current.source.Steps)
		if stepIndex >= len(candidate.source.Steps) {
			return errors.New("batched merge has schema additions after its final migration")
		}
		step := candidate.source.Steps[stepIndex]
		if source.HexDigest() != step.ToDigest {
			// A single canonical transition may introduce several fragments.
			continue
		}
		stepName, stepBytes, err := stepFileForID(migrationStepFiles(candidate.files), step.ID)
		if err != nil {
			return err
		}
		files[stepName] = stepBytes
		snapshotName := snapshotRoot + "/" + step.FromDigest + ".sql.gz"
		files[snapshotName] = candidate.files[snapshotName]
		files[schemaDigestPath] = []byte(source.HexDigest() + "\n")
		if source.HexDigest() == candidate.source.HexDigest() {
			files[schemaDigestPath] = candidate.files[schemaDigestPath]
		}
		next, err := buildTreeState(files)
		if err != nil {
			return fmt.Errorf("migration %s merge intermediate: %w", step.ID, err)
		}
		if err := validateTransition(current, next); err != nil {
			return fmt.Errorf("migration %s merge transition: %w", step.ID, err)
		}
		current = next
	}
	if !equalInputFiles(current.files, candidate.files) {
		return errors.New("batched merge does not reconstruct every exact intermediate Build SQL and migration input")
	}
	return nil
}

func validateTransition(previous, candidate treeState) error {
	previousDigest := previous.source.HexDigest()
	candidateDigest := candidate.source.HexDigest()
	previousSidecar := previous.files[schemaDigestPath]
	candidateSidecar := candidate.files[schemaDigestPath]
	if candidateDigest == previousDigest {
		if !bytes.Equal(previousSidecar, candidateSidecar) {
			return errors.New("schema.sha256 changed without a schema digest change and migration step")
		}
		if err := compareImmutableMigrationInputs(previous, candidate); err != nil {
			return err
		}
		if len(migrationStepFiles(candidate.files)) != len(migrationStepFiles(previous.files)) {
			return errors.New("schema digest did not change but a new migration step was added")
		}
		return nil
	}

	if err := compareImmutableMigrationInputs(previous, candidate); err != nil {
		return err
	}
	addedSteps := addedInputFiles(previous.files, candidate.files, isMigrationSQL)
	addedSnapshots := addedInputFiles(previous.files, candidate.files, isSnapshot)
	if len(addedSteps) != 1 {
		return fmt.Errorf("schema digest changed from %s to %s; expected exactly one new migration step, found %d", previousDigest, candidateDigest, len(addedSteps))
	}
	if len(addedSnapshots) != 1 {
		return fmt.Errorf("schema digest changed from %s to %s; expected exactly one new snapshot, found %d", previousDigest, candidateDigest, len(addedSnapshots))
	}
	if len(candidate.source.Steps) != len(previous.source.Steps)+1 {
		return fmt.Errorf("schema digest changed but migration chain length did not advance by one")
	}
	newStep := candidate.source.Steps[len(candidate.source.Steps)-1]
	if newStep.FromDigest != previousDigest || newStep.ToDigest != candidateDigest {
		return fmt.Errorf("new migration does not map %s to %s", previousDigest, candidateDigest)
	}
	expectedSnapshot := snapshotRoot + "/" + previousDigest + ".sql.gz"
	if addedSnapshots[0] != expectedSnapshot {
		return fmt.Errorf("new migration snapshot is %q, want %q", addedSnapshots[0], expectedSnapshot)
	}
	expanded, err := expandSnapshot(candidate.files[expectedSnapshot])
	if err != nil {
		return fmt.Errorf("read new migration snapshot: %w", err)
	}
	if !bytes.Equal(expanded, previous.source.SQL) {
		return fmt.Errorf("new migration snapshot %q is not the exact previous Build SQL", expectedSnapshot)
	}
	return nil
}

func compareImmutableMigrationInputs(previous, candidate treeState) error {
	for _, filename := range sortedKeys(previous.files) {
		if !isMigrationInput(filename) {
			continue
		}
		previousBytes := previous.files[filename]
		candidateBytes, ok := candidate.files[filename]
		if !ok {
			return fmt.Errorf("immutable migration input %q was deleted", filename)
		}
		if !bytes.Equal(previousBytes, candidateBytes) {
			return fmt.Errorf("immutable migration input %q was modified", filename)
		}
	}
	return nil
}

func addedInputFiles(previous, candidate map[string][]byte, match func(string) bool) []string {
	var added []string
	for filename := range candidate {
		if match(filename) {
			if _, existed := previous[filename]; !existed {
				added = append(added, filename)
			}
		}
	}
	sort.Strings(added)
	return added
}

func migrationStepFiles(files map[string][]byte) map[string][]byte {
	steps := make(map[string][]byte)
	for filename, contents := range files {
		if isMigrationSQL(filename) {
			steps[filename] = contents
		}
	}
	return steps
}

func migrationSnapshotFiles(files map[string][]byte) map[string][]byte {
	snapshots := make(map[string][]byte)
	for filename, contents := range files {
		if isSnapshot(filename) {
			snapshots[filename] = contents
		}
	}
	return snapshots
}

func stepFileForID(files map[string][]byte, id string) (string, []byte, error) {
	var matches []string
	for filename := range files {
		base := path.Base(filename)
		if strings.HasPrefix(base, id+"_") {
			matches = append(matches, filename)
		}
	}
	sort.Strings(matches)
	if len(matches) != 1 {
		return "", nil, fmt.Errorf("migration %s has %d matching files", id, len(matches))
	}
	return matches[0], files[matches[0]], nil
}

func expandSnapshot(compressed []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	expanded, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return expanded, nil
}

func parseDigestFile(contents []byte) (string, error) {
	digest := strings.TrimSpace(string(contents))
	if !validDigest(digest) {
		return "", errors.New("expected one lowercase SHA-256 digest")
	}
	return digest, nil
}

func validDigest(digest string) bool {
	if len(digest) != sha256.Size*2 || digest != strings.ToLower(digest) {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func isTreeInput(filename string) bool {
	if filename == schemaDigestPath || isSchemaSQL(filename) || isMigrationSQL(filename) || isSnapshot(filename) {
		return true
	}
	if strings.HasPrefix(filename, schemaRoot+"/") {
		return filename != schemaRoot+"/embed.go"
	}
	if strings.HasPrefix(filename, migrationRoot+"/") {
		return filename != migrationRoot+"/embed.go"
	}
	return false
}

func isSchemaSQL(filename string) bool {
	return strings.HasPrefix(filename, schemaRoot+"/") &&
		!strings.Contains(strings.TrimPrefix(filename, schemaRoot+"/"), "/") &&
		strings.HasSuffix(filename, ".sql")
}

func isMigrationSQL(filename string) bool {
	return strings.HasPrefix(filename, migrationRoot+"/") &&
		!strings.Contains(strings.TrimPrefix(filename, migrationRoot+"/"), "/") &&
		strings.HasSuffix(filename, ".sql")
}

func isSnapshot(filename string) bool {
	if !strings.HasPrefix(filename, snapshotRoot+"/") || !strings.HasSuffix(filename, ".sql.gz") {
		return false
	}
	return !strings.Contains(strings.TrimPrefix(filename, snapshotRoot+"/"), "/")
}

func isMigrationInput(filename string) bool {
	return isMigrationSQL(filename) || isSnapshot(filename)
}

func sqlUnderManagedRoot(filename string) bool {
	return (strings.HasPrefix(filename, schemaRoot+"/") || strings.HasPrefix(filename, migrationRoot+"/")) && strings.HasSuffix(filename, ".sql")
}

func equalInputFiles(left, right map[string][]byte) bool {
	keys := sortedUnion(left, right)
	for _, filename := range keys {
		if _, leftOK := left[filename]; !leftOK {
			return false
		}
		if _, rightOK := right[filename]; !rightOK {
			return false
		}
		if !bytes.Equal(left[filename], right[filename]) {
			return false
		}
	}
	return true
}

func cloneFiles(files map[string][]byte) map[string][]byte {
	cloned := make(map[string][]byte, len(files))
	for filename, contents := range files {
		cloned[filename] = append([]byte(nil), contents...)
	}
	return cloned
}

func sortedUnion(left, right map[string][]byte) []string {
	seen := make(map[string]struct{}, len(left)+len(right))
	for filename := range left {
		seen[filename] = struct{}{}
	}
	for filename := range right {
		seen[filename] = struct{}{}
	}
	keys := make([]string, 0, len(seen))
	for filename := range seen {
		keys = append(keys, filename)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeys(files map[string][]byte) []string {
	keys := make([]string, 0, len(files))
	for filename := range files {
		keys = append(keys, filename)
	}
	sort.Strings(keys)
	return keys
}

func firstParent(root string) (string, error) {
	output, err := gitOutput(root, "rev-parse", "HEAD^")
	if err != nil {
		return "", err
	}
	parent := strings.TrimSpace(string(output))
	if parent == "" {
		return "", errors.New("HEAD has no first parent")
	}
	return parent, nil
}

func gitPaths(root string, args ...string) ([]string, error) {
	output, err := gitOutput(root, args...)
	if err != nil {
		return nil, err
	}
	return nulSeparated(output), nil
}

func gitBlob(root, object string) ([]byte, error) {
	return gitOutput(root, "cat-file", "blob", object)
}

func gitOutput(root string, args ...string) ([]byte, error) {
	command := exec.Command("git", args...) // #nosec G204 -- arguments are fixed Git plumbing values or repository paths.
	command.Dir = root
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, message)
		}
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return output, nil
}

func nulSeparated(output []byte) []string {
	parts := bytes.Split(output, []byte{0})
	paths := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) != 0 {
			paths = append(paths, filepath.ToSlash(string(part)))
		}
	}
	return paths
}
