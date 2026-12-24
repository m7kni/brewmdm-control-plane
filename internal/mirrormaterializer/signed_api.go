//go:build linux || darwin

package mirrormaterializer

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// declaredFormula is the part of one formula of the internal packages document
// that a closure depends on. Upstream writes a symbol as a string with a leading
// colon and leaves out blank members.
type declaredFormula struct {
	StableVersion    string            `json:"stable_version"`
	Revision         int64             `json:"revision"`
	License          json.RawMessage   `json:"license"`
	BottleTag        string            `json:"bottle_tag"`
	BottleChecksum   string            `json:"bottle_checksum"`
	ManifestChecksum string            `json:"bottle_manifest_checksum"`
	Dependencies     []json.RawMessage `json:"stable_dependencies"`
	UsesFromMacOS    []json.RawMessage `json:"stable_uses_from_macos"`
}

// checkDeclaredFormula compares one formula of the verified document with the
// request. It returns every name the request may list as a runtime dependency
// for this cell, and refuses a request that leaves out one this cell needs.
func checkDeclaredFormula(raw json.RawMessage, formula exportFormula, cell exportCell) (map[string]bool, error) {
	var declared declaredFormula
	if json.Unmarshal(raw, &declared) != nil {
		return nil, refuse(ImportAltered, RoleAPIDocument)
	}
	version := declared.StableVersion
	if declared.Revision > 0 {
		version += "_" + strconv.FormatInt(declared.Revision, 10)
	}
	if version != formula.Version {
		return nil, refuse(ImportAltered, RoleAPIDocument)
	}
	licence, ok := declaredLicence(declared.License)
	if !ok {
		return nil, refuse(ImportIncomplete, RoleAPIDocument)
	}
	if licence != formula.DeclaredLicence {
		return nil, refuse(ImportAltered, RoleAPIDocument)
	}
	var bottle exportBottle
	for _, candidate := range formula.Bottles {
		if candidate.BottleTag == cell.BottleTag {
			bottle = candidate
		}
	}
	switch {
	case declared.BottleChecksum == "":
		return nil, refuse(ImportIncomplete, RoleBottleBlob)
	case declared.BottleTag != "" && declared.BottleTag != ":all" && declared.BottleTag != ":"+cell.BottleTag:
		// The document offers only another platform's bottle for this cell.
		return nil, refuse(ImportWrongPlatform, RoleBottleBlob)
	case declared.ManifestChecksum == "":
		// Without a signed manifest digest the client falls back to an index or a tag.
		return nil, refuse(ImportUnsupportedClient, RoleOCIManifest)
	case declared.BottleChecksum != bottle.Blob.SHA256:
		return nil, refuse(ImportAltered, RoleBottleBlob)
	case declared.ManifestChecksum != bottle.Manifest.SHA256:
		return nil, refuse(ImportAltered, RoleOCIManifest)
	}
	required, optional, err := declaredDependencies(declared, cell)
	if err != nil {
		return nil, refuse(ImportAltered, RoleAPIDocument)
	}
	listed := map[string]bool{}
	for _, name := range formula.RuntimeDependencies {
		listed[name] = true
	}
	allowed := optional
	for name := range required {
		if !listed[name] {
			return nil, refuse(ImportIncomplete, roleRequest)
		}
		allowed[name] = true
	}
	return allowed, nil
}

// declaredLicence is the exact upstream licence expression: the string itself,
// or the document's own JSON for an expression with operators.
func declaredLicence(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	if trimmed[0] == '"' {
		var value string
		if json.Unmarshal(trimmed, &value) != nil || value == "" {
			return "", false
		}
		return value, true
	}
	var compact bytes.Buffer
	if json.Compact(&compact, trimmed) != nil {
		return "", false
	}
	return compact.String(), true
}

// declaredDependencies splits a formula's runtime dependencies on this cell into
// those it needs and those it names conditionally. Build, test and optional
// dependencies are not part of a bottle closure; a requirement has no formula.
func declaredDependencies(declared declaredFormula, cell exportCell) (required, optional map[string]bool, err error) {
	required, optional = map[string]bool{}, map[string]bool{}
	for _, raw := range declared.Dependencies {
		name, runtime, _, err := declaredDependency(raw)
		if err != nil {
			return nil, nil, err
		}
		if name != "" && runtime {
			required[name] = true
		}
	}
	for _, raw := range declared.UsesFromMacOS {
		// [dependency] or [dependency, {":since": ":name"}].
		var parts []json.RawMessage
		if json.Unmarshal(raw, &parts) != nil || len(parts) == 0 || len(parts) > 2 {
			return nil, nil, errRefused
		}
		name, runtime, since, err := declaredDependency(parts[0])
		if err != nil {
			return nil, nil, err
		}
		if len(parts) == 2 {
			var bounds map[string]string
			if json.Unmarshal(parts[1], &bounds) != nil {
				return nil, nil, errRefused
			}
			since = bounds[":since"]
		}
		if name == "" || !runtime {
			continue
		}
		optional[name] = true
		// macOS itself provides the formula, from the named release on when one is named.
		if since != "" && macOSOrder(strings.TrimPrefix(cell.BottleTag, "arm64_")) < macOSOrder(strings.TrimPrefix(since, ":")) {
			required[name] = true
		}
	}
	return required, optional, nil
}

// declaredDependency reads "name", {"name": ":tag"}, {"name": [":tag"]} or a
// requirement, whose only key is a symbol.
func declaredDependency(raw json.RawMessage) (name string, runtime bool, since string, err error) {
	if json.Unmarshal(raw, &name) == nil {
		if strings.HasPrefix(name, ":") {
			return "", false, "", nil
		}
		return name, true, "", nil
	}
	name = ""
	var tagged map[string]json.RawMessage
	if json.Unmarshal(raw, &tagged) != nil {
		return "", false, "", errRefused
	}
	runtime = true
	for key, value := range tagged {
		if strings.HasPrefix(key, ":") {
			if key == ":since" && json.Unmarshal(value, &since) != nil {
				return "", false, "", errRefused
			}
			continue
		}
		if name != "" {
			return "", false, "", errRefused
		}
		name = key
		var tags []string
		var tag string
		switch {
		case json.Unmarshal(value, &tag) == nil:
			tags = []string{tag}
		case json.Unmarshal(value, &tags) != nil:
			return "", false, "", errRefused
		}
		for _, tag := range tags {
			if tag == ":build" || tag == ":test" || tag == ":optional" {
				runtime = false
			}
		}
	}
	return name, runtime, since, nil
}

// macOSOrder orders macOS release names. A name this build does not know is a
// release newer than every one it does.
func macOSOrder(name string) int {
	releases := []string{"high_sierra", "mojave", "catalina", "big_sur", "monterey", "ventura", "sonoma", "sequoia", "tahoe"}
	for index, release := range releases {
		if release == name {
			return index
		}
	}
	return len(releases)
}
