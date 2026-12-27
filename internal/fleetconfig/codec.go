package fleetconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

func (c Codec) DecodeAndCanonicalize(in Input) (ValidatedBundle, error) {
	if !boundsAvailable() || c.Limits.MaximumTargets <= 0 {
		return ValidatedBundle{}, failure("unavailable")
	}
	if in.Root.Path != "fleet.json" || in.Root.Symlink || uint64(len(in.Root.Content)) > fleetBounds.RootBytes || uint64(len(in.Files)) > fleetBounds.ResourceFiles {
		return ValidatedBundle{}, invalid()
	}
	total := uint64(len(in.Root.Content))
	if total > fleetBounds.BundleBytes {
		return ValidatedBundle{}, invalid()
	}
	for _, f := range in.Files {
		if f.Symlink || uint64(len(f.Content)) > fleetBounds.ResourceBytes {
			return ValidatedBundle{}, invalid()
		}
		var ok bool
		total, ok = addWithin(total, uint64(len(f.Content)), fleetBounds.BundleBytes)
		if !ok {
			return ValidatedBundle{}, invalid()
		}
	}
	v, e := parseJSON(in.Root.Content)
	if e != nil {
		return ValidatedBundle{}, e
	}
	m, e := object(v, []string{"apiVersion", "kind", "instance", "sourceRevision", "scope", "resources"}, "adopt")
	if e != nil {
		return ValidatedBundle{}, e
	}
	if raw, ok := m["adopt"]; ok {
		bindings, ok := raw.([]any)
		if !ok || len(bindings) == 0 {
			return ValidatedBundle{}, invalid()
		}
		for _, binding := range bindings {
			if _, e = object(binding, []string{"key", "from"}); e != nil {
				return ValidatedBundle{}, e
			}
		}
	}
	if _, e = object(m["scope"], []string{"mode"}, "kinds", "keys"); e != nil {
		return ValidatedBundle{}, e
	}
	sm := m["scope"].(map[string]any)
	for _, k := range []string{"kinds", "keys"} {
		if x, ok := sm[k]; ok {
			a, ok := x.([]any)
			if !ok || len(a) == 0 {
				return ValidatedBundle{}, invalid()
			}
		}
	}
	refs, ok := m["resources"].([]any)
	if !ok || len(refs) != len(in.Files) {
		return ValidatedBundle{}, invalid()
	}
	for _, ref := range refs {
		if _, e = object(ref, []string{"path", "sha256"}); e != nil {
			return ValidatedBundle{}, e
		}
	}
	var fleet Fleet
	if decodeValue(v, &fleet) != nil || fleet.APIVersion != APIVersion || fleet.Kind != "Fleet" || !canonicalid.Valid(fleet.Instance) || !validSourceRevision(fleet.SourceRevision) {
		return ValidatedBundle{}, invalid()
	}
	fleet.Scope, e = ValidateScope(fleet.Scope)
	if e != nil {
		return ValidatedBundle{}, e
	}
	files := map[string]File{}
	for _, f := range in.Files {
		if _, exists := files[f.Path]; exists {
			return ValidatedBundle{}, invalid()
		}
		files[f.Path] = f
	}
	b := ValidatedBundle{Fleet: fleet, Documents: []Document{}, Files: []File{}}
	keys := map[string]bool{}
	paths := map[string]bool{}
	members := uint64(0)
	for i, ref := range b.Fleet.Resources {
		f, ok := files[ref.Path]
		if !ok || paths[ref.Path] || !digestPattern.MatchString(ref.SHA256) || hashHex(f.Content) != ref.SHA256 {
			return ValidatedBundle{}, invalid()
		}
		paths[ref.Path] = true
		r, e := resourceFromBytes(f.Content)
		if e != nil {
			return ValidatedBundle{}, e
		}
		if !validPath(ref.Path, r.Kind) || keys[r.Key] || !selected(fleet.Scope, r.Kind, r.Key) {
			return ValidatedBundle{}, invalid()
		}
		keys[r.Key] = true
		r, raw, e := CanonicalizeResource(r, c.Limits)
		if e != nil {
			return ValidatedBundle{}, e
		}
		if r.Kind == "StaticGroup" && r.DesiredState == "present" {
			var s staticSpec
			if decodeSpec(r, &s) != nil {
				return ValidatedBundle{}, invalid()
			}
			var ok bool
			serials, _ := serialSpec(r)
			members, ok = addWithin(members, uint64(len(s.Members)+len(serials.SerialNumbers)+len(serials.OmittedMembers)), fleetBounds.StaticMembershipsTotal())
			if !ok {
				return ValidatedBundle{}, invalid()
			}
		}
		b.Documents = append(b.Documents, Document{Path: ref.Path, Resource: r, Canonical: raw})
		b.Files = append(b.Files, File{Path: ref.Path, Content: append([]byte(nil), raw...)})
		b.Fleet.Resources[i].SHA256 = hashHex(raw)
	}
	if e = validateAdoptions(b.Fleet.Adopt, b.Documents); e != nil {
		return ValidatedBundle{}, e
	}
	sort.Slice(b.Fleet.Resources, func(i, j int) bool { return b.Fleet.Resources[i].Path < b.Fleet.Resources[j].Path })
	sort.Slice(b.Documents, func(i, j int) bool { return b.Documents[i].Path < b.Documents[j].Path })
	sort.Slice(b.Files, func(i, j int) bool { return b.Files[i].Path < b.Files[j].Path })
	b.Root, e = CanonicalJSON(b.Fleet)
	if e != nil {
		return ValidatedBundle{}, e
	}
	b.BundleDigest = bundleDigest(b)
	return b, nil
}
func hashHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
