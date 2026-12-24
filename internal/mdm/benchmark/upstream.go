package benchmark

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- Git blob IDs are SHA-1 by definition.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"strings"

	"gopkg.in/yaml.v3"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// Refusal codes of the upstream projection.
const (
	RefusedSourceUnavailable = "source-unavailable"
	RefusedSourceBound       = "source-bound"
	RefusedSourceShape       = "source-shape"
)

const upstreamRuleRoot = "src/mscp/data/rules"

var errShape = errors.New("benchmark source shape")

// Project reads a checkout of the pinned source and returns the candidate:
// only the allowed facts, taken by name from the fixed places the design
// lists. The baseline, licence and credits files must be the pinned blobs. It
// reads nothing else from a file than the fields named here, and no refusal
// carries file text.
func Project(checkout fs.FS, source Source, limits adminapi.BenchmarkSourceLimits) (Candidate, error) {
	if checkout == nil {
		return Candidate{}, refuse(RefusedSourceUnavailable)
	}
	for _, pin := range []FilePin{source.Licence.File, source.Credits} {
		if _, err := readPinned(checkout, pin, limits); err != nil {
			return Candidate{}, err
		}
	}
	raw, err := readPinned(checkout, source.Baseline, limits)
	if err != nil {
		return Candidate{}, err
	}
	root, err := parseYAML(raw, limits)
	if err != nil {
		return Candidate{}, err
	}
	baseline, err := projectBaseline(root, source, limits)
	if err != nil {
		return Candidate{}, err
	}
	directories, err := ruleDirectories(checkout, limits)
	if err != nil {
		return Candidate{}, err
	}
	candidate := Candidate{Format: CandidateFormat, Source: source, Baseline: baseline, Rules: make([]CandidateRule, 0, len(baseline.Rules))}
	for index, id := range baseline.Rules {
		rule, err := projectRule(checkout, directories, id, limits)
		if err != nil {
			var refusal *Refusal
			if errors.As(err, &refusal) && refusal.Index < 0 {
				refusal.Index = index
			}
			return Candidate{}, err
		}
		candidate.Rules = append(candidate.Rules, rule)
	}
	return candidate, nil
}

func projectBaseline(root *yaml.Node, source Source, limits adminapi.BenchmarkSourceLimits) (CandidateBaseline, error) {
	platform, err := mapping(root, "platform")
	if err != nil {
		return CandidateBaseline{}, refuse(RefusedSourceShape)
	}
	osName, errOS := scalar(platform, "os")
	version, errVersion := scalar(platform, "version")
	profile, errProfile := sequence(root, "profile")
	if errOS != nil || errVersion != nil || errProfile != nil {
		return CandidateBaseline{}, refuse(RefusedSourceShape)
	}
	baseline := CandidateBaseline{ID: strings.TrimSuffix(path.Base(source.Baseline.Path), ".yaml"), OS: osName, Version: version, Rules: []string{}}
	for _, section := range profile.Content {
		rules, err := sequence(section, "rules")
		if err != nil {
			return CandidateBaseline{}, refuse(RefusedSourceShape)
		}
		for _, item := range rules.Content {
			index := len(baseline.Rules)
			if uint64(index) >= limits.Rules {
				return CandidateBaseline{}, refuse(RefusedSourceBound)
			}
			if item.Kind != yaml.ScalarNode || uint64(len(item.Value)) > limits.RuleIDChars || !ruleIDPattern.MatchString(item.Value) {
				return CandidateBaseline{}, refuseRecord(RefusedRuleIdentifier, index)
			}
			baseline.Rules = append(baseline.Rules, item.Value)
		}
	}
	return baseline, nil
}

func ruleDirectories(checkout fs.FS, limits adminapi.BenchmarkSourceLimits) ([]string, error) {
	if limits.RuleDirectories == 0 || limits.RuleDirectories >= math.MaxInt32 {
		return nil, refuse(RefusedSourceBound)
	}
	file, err := checkout.Open(upstreamRuleRoot)
	if err != nil {
		return nil, refuse(RefusedSourceUnavailable)
	}
	defer func() { _ = file.Close() }()
	directory, ok := file.(fs.ReadDirFile)
	if !ok {
		return nil, refuse(RefusedSourceUnavailable)
	}
	// Read at most one extra entry to distinguish exactly at the cap from
	// overflow. A short read is not necessarily EOF.
	remaining := int(limits.RuleDirectories) + 1
	var directories []string
	for {
		entries, readErr := directory.ReadDir(remaining)
		end := errors.Is(readErr, io.EOF)
		if !end && (readErr != nil || len(entries) == 0) {
			return nil, refuse(RefusedSourceUnavailable)
		}
		remaining -= len(entries)
		if remaining <= 0 {
			return nil, refuse(RefusedSourceBound)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				directories = append(directories, upstreamRuleRoot+"/"+entry.Name())
			}
		}
		if end {
			return directories, nil
		}
	}
}

// projectRule takes one rule's id, path, blob and check locator. The check is
// present when platforms.macOS.enforcement_info.check is; its body is not read.
func projectRule(checkout fs.FS, directories []string, id string, limits adminapi.BenchmarkSourceLimits) (CandidateRule, error) {
	var name string
	for _, directory := range directories {
		candidate := directory + "/" + id + ".yaml"
		if _, err := fs.Stat(checkout, candidate); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return CandidateRule{}, refuse(RefusedSourceUnavailable)
		}
		if name != "" {
			return CandidateRule{}, refuse(RefusedRuleDuplicate)
		}
		name = candidate
	}
	if name == "" {
		return CandidateRule{}, refuse(RefusedRuleMissing)
	}
	raw, err := readBounded(checkout, name, limits)
	if err != nil {
		return CandidateRule{}, err
	}
	root, err := parseYAML(raw, limits)
	if err != nil {
		return CandidateRule{}, err
	}
	if found, err := scalar(root, "id"); err != nil || found != id {
		return CandidateRule{}, refuse(RefusedRuleMoved)
	}
	rule := CandidateRule{ID: id, Path: name, Blob: gitBlob(raw)}
	node := root
	for _, key := range []string{"platforms", "macOS", "enforcement_info", "check"} {
		next, err := child(node, key)
		if err != nil {
			return CandidateRule{}, refuse(RefusedSourceShape)
		}
		if next == nil || next.Tag == "!!null" {
			return rule, nil
		}
		node = next
	}
	rule.CheckID = &id
	return rule, nil
}

func readPinned(checkout fs.FS, pin FilePin, limits adminapi.BenchmarkSourceLimits) ([]byte, error) {
	raw, err := readBounded(checkout, pin.Path, limits)
	if err != nil {
		return nil, err
	}
	if gitBlob(raw) != pin.Blob {
		return nil, refuse(RefusedSourceMismatch)
	}
	return raw, nil
}

func readBounded(checkout fs.FS, name string, limits adminapi.BenchmarkSourceLimits) ([]byte, error) {
	file, err := checkout.Open(name)
	if err != nil {
		return nil, refuse(RefusedSourceUnavailable)
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, int64(limits.FileBytes)+1)) // #nosec G115 -- the limits file bounds it below MaxInt32.
	if err != nil {
		return nil, refuse(RefusedSourceUnavailable)
	}
	if uint64(len(raw)) > limits.FileBytes {
		return nil, refuse(RefusedSourceBound)
	}
	return raw, nil
}

func gitBlob(raw []byte) string {
	hash := sha1.New() // #nosec G401 -- Git blob IDs are SHA-1 by definition.
	_, _ = fmt.Fprintf(hash, "blob %d\x00", len(raw))
	_, _ = hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil))
}

// parseYAML reads exactly one document whose root is a mapping, within the
// depth and node bounds, with no alias and no key written twice.
func parseYAML(raw []byte, limits adminapi.BenchmarkSourceLimits) (*yaml.Node, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var document yaml.Node
	if decoder.Decode(&document) != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, refuse(RefusedSourceShape)
	}
	var extra yaml.Node
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return nil, refuse(RefusedSourceShape)
	}
	root := document.Content[0]
	type item struct {
		node  *yaml.Node
		depth uint64
	}
	pending, nodes := []item{{root, 1}}, uint64(0)
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if nodes++; nodes > limits.YAMLNodes || current.depth > limits.NestingDepth {
			return nil, refuse(RefusedSourceBound)
		}
		switch current.node.Kind {
		case yaml.AliasNode:
			return nil, refuse(RefusedSourceShape)
		case yaml.MappingNode:
			seen := map[string]bool{}
			for index := 0; index < len(current.node.Content); index += 2 {
				key := current.node.Content[index]
				if key.Kind != yaml.ScalarNode || seen[key.Value] {
					return nil, refuse(RefusedSourceShape)
				}
				seen[key.Value] = true
			}
		}
		for _, next := range current.node.Content {
			pending = append(pending, item{next, current.depth + 1})
		}
	}
	return root, nil
}

// child is the value of a mapping's key, or nil when the key is absent. A node
// that is not a mapping has no keys to read and is an error.
func child(node *yaml.Node, key string) (*yaml.Node, error) {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, errShape
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1], nil
		}
	}
	return nil, nil
}

func mapping(node *yaml.Node, key string) (*yaml.Node, error) {
	value, err := child(node, key)
	if err != nil || value == nil || value.Kind != yaml.MappingNode {
		return nil, errShape
	}
	return value, nil
}

func sequence(node *yaml.Node, key string) (*yaml.Node, error) {
	value, err := child(node, key)
	if err != nil || value == nil || value.Kind != yaml.SequenceNode {
		return nil, errShape
	}
	return value, nil
}

func scalar(node *yaml.Node, key string) (string, error) {
	value, err := child(node, key)
	if err != nil || value == nil || value.Kind != yaml.ScalarNode || value.Value == "" {
		return "", errShape
	}
	return value.Value, nil
}
