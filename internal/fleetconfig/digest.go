package fleetconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"slices"
	"sort"
)

type preimage struct{ h hash.Hash }

func newPreimage(domain string) *preimage {
	p := &preimage{sha256.New()}
	p.h.Write([]byte(domain))
	p.h.Write([]byte{0})
	return p
}
func (p *preimage) u64(n uint64)   { var b [8]byte; binary.BigEndian.PutUint64(b[:], n); p.h.Write(b[:]) }
func (p *preimage) frame(b []byte) { p.u64(uint64(len(b))); p.h.Write(b) }
func (p *preimage) str(s string)   { p.frame([]byte(s)) }
func (p *preimage) optional(b []byte) {
	if b == nil {
		p.h.Write([]byte{0})
		return
	}
	p.h.Write([]byte{1})
	p.frame(b)
}
func (p *preimage) revision(n *uint64) {
	if n == nil {
		p.h.Write([]byte{0})
		return
	}
	p.h.Write([]byte{1})
	p.u64(*n)
}
func (p *preimage) sum() string { return hex.EncodeToString(p.h.Sum(nil)) }
func bundleDigest(b ValidatedBundle) string {
	p := newPreimage("brewmdm.fleet-config.bundle.v2")
	p.frame(b.Root)
	p.u64(uint64(len(b.Documents)))
	for _, d := range b.Documents {
		p.str(d.Path)
		p.frame(d.Canonical)
	}
	return p.sum()
}

func ObservedStateDigest(s *Snapshot, b ValidatedBundle) (string, error) {
	records, e := snapshotRecords(s, b)
	if e != nil {
		return "", e
	}
	scope, e := CanonicalJSON(b.Fleet.Scope)
	if e != nil {
		return "", e
	}
	p := newPreimage("brewmdm.fleet-config.observed-state.v2")
	p.str(s.Instance)
	p.frame(scope)
	p.u64(uint64(len(records)))
	for _, r := range records {
		p.str(r.Class)
		p.str(r.Kind)
		p.str(r.Key)
		if r.Exists {
			p.h.Write([]byte{1})
		} else {
			p.h.Write([]byte{0})
		}
		p.revision(r.ObservedRevision)
		p.optional(r.CanonicalObservation)
	}
	return p.sum(), nil
}
func snapshotRecords(s *Snapshot, b ValidatedBundle) ([]Observation, error) {
	if !boundsAvailable() || s == nil {
		return nil, failure("unavailable")
	}
	if s.Instance != b.Fleet.Instance {
		return nil, failure("instance-mismatch")
	}
	scope, e := ValidateScope(s.Scope)
	if e != nil {
		return nil, failure("unavailable")
	}
	a, e := CanonicalJSON(scope)
	if e != nil {
		return nil, e
	}
	z, e := CanonicalJSON(b.Fleet.Scope)
	if e != nil || !bytes.Equal(a, z) {
		return nil, failure("unavailable")
	}
	records := map[string]Observation{}
	deletes := explicitStaticDeletes(b.Documents)
	live := map[string]LiveResource{}
	counts := map[string]int{}
	for _, r := range s.Resources {
		if directories[r.Kind] == "" || !validKey(r.Key) || r.Revision == 0 {
			return nil, failure("unavailable")
		}
		if _, ok := live[r.Key]; ok {
			return nil, failure("unavailable")
		}
		live[r.Key] = r
		counts[r.Kind]++
		if uint64(counts[r.Kind]) > fleetBounds.SnapshotRowsPerKind || uint64(len(live)) > fleetBounds.SnapshotRowsTotal { // #nosec G115 -- lengths and counts are non-negative.
			return nil, failure("unavailable")
		}
		if !selected(scope, r.Kind, r.Key) {
			continue
		}
		evidence := r.Canonical
		if r.witness != "" {
			evidence = append(append(slices.Clone(r.Canonical), 0), r.witness...)
		}
		if r.deleteObservation != nil {
			if r.Kind != "StaticGroup" || r.Canonical != nil || !deletes[r.Key] {
				return nil, failure("unrepresentable-resource")
			}
			evidence = r.deleteObservation
		} else {
			rr, e := resourceFromBytes(r.Canonical)
			if e != nil || rr.APIVersion != APIVersion || rr.Key != r.Key || rr.Kind != r.Kind || rr.DesiredState != "present" {
				return nil, failure("unavailable")
			}
		}
		rev := r.Revision
		records[r.Key] = Observation{Class: "resource", Kind: r.Kind, Key: r.Key, Exists: true, ObservedRevision: &rev, CanonicalObservation: evidence}
	}
	docs := map[string]bool{}
	for _, d := range b.Documents {
		r := d.Resource
		if !selected(scope, r.Kind, r.Key) || docs[r.Key] {
			return nil, invalid()
		}
		docs[r.Key] = true
		if l, ok := live[r.Key]; ok {
			if l.Kind != r.Kind {
				return nil, failure("identity-kind-conflict")
			}
		} else {
			records[r.Key] = Observation{Class: "resource", Kind: r.Kind, Key: r.Key}
		}
	}
	for _, key := range scope.Keys {
		if _, ok := live[key]; !ok && !docs[key] {
			return nil, failure("not-found")
		}
	}
	out := make([]Observation, 0, len(records)+len(s.Dependencies))
	for _, r := range records {
		out = append(out, r)
		if resource, ok := live[r.Key]; ok && resource.OwnershipObservation != nil {
			out = append(out, Observation{Class: "ownership", Kind: r.Kind, Key: r.Key, Exists: true, CanonicalObservation: resource.OwnershipObservation})
		}
	}
	deps := map[string]Observation{}
	for _, r := range s.Dependencies {
		if e := validateDependency(r); e != nil {
			return nil, e
		}
		key := r.Kind + "\x00" + r.Key
		if old, ok := deps[key]; ok {
			if old.Exists != r.Exists || !equalRevision(old.ObservedRevision, r.ObservedRevision) || !bytes.Equal(old.CanonicalObservation, r.CanonicalObservation) {
				return nil, failure("unavailable")
			}
			continue
		}
		deps[key] = r
		out = append(out, r)
	}
	if e := validateReferences(s, b, deps); e != nil {
		return nil, e
	}
	sort.Slice(out, func(i, j int) bool {
		a, z := out[i], out[j]
		if a.Class != z.Class {
			return a.Class < z.Class
		}
		if a.Kind != z.Kind {
			return a.Kind < z.Kind
		}
		return a.Key < z.Key
	})
	return out, nil
}
func equalRevision(a, b *uint64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
func planDigest(plan Plan) (string, error) {
	scope, e := CanonicalJSON(plan.Scope)
	if e != nil {
		return "", e
	}
	p := newPreimage("brewmdm.fleet-config.plan.v2")
	p.str(plan.APIVersion)
	p.str(plan.Instance)
	p.str(plan.SourceRevision)
	p.frame(scope)
	for _, s := range []string{plan.BundleDigest, plan.ObservedStateDigest} {
		if !digestPattern.MatchString(s) {
			return "", failure("unavailable")
		}
		raw, e := hex.DecodeString(s)
		if e != nil {
			return "", failure("unavailable")
		}
		p.h.Write(raw)
	}
	p.str(plan.GeneratedAt)
	p.str(plan.ExpiresAt)
	p.u64(uint64(len(plan.Entries)))
	for _, e := range plan.Entries {
		p.str(e.Path)
		p.str(e.Kind)
		p.str(e.Key)
		p.str(e.Action)
		p.optional(e.Before)
		p.optional(e.After)
		p.revision(e.ObservedRevision)
		if e.Members != nil {
			members, err := CanonicalJSON(e.Members)
			if err != nil {
				return "", err
			}
			p.frame(members)
		}
		if len(e.Notes) > 0 {
			notes, err := CanonicalJSON(e.Notes)
			if err != nil {
				return "", err
			}
			p.frame(notes)
		}
	}
	return p.sum(), nil
}
