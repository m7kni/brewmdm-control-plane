package fleetconfig

import (
	"errors"
	"sort"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// identity returns the resource an adoption names, or "" when from is not the
// derived key of an adoptable resource of this kind.
func (ref AdoptRef) identity(kind string) string {
	if kind != "StaticGroup" && kind != "DynamicGroup" && kind != gitProfileAssignment && !softwareKind(kind) {
		return ""
	}
	id, ok := strings.CutPrefix(ref.From, importedKey(kind, ""))
	if !ok || !canonicalid.Valid(id) {
		return ""
	}
	return id
}

// adoptedIDs lists the live resources of these kinds that a bundle adopts. They
// have no key until the apply writes it, so a lock by key misses them.
func adoptedIDs(bundle ValidatedBundle, kind func(string) bool) []string {
	kinds, ids := map[string]string{}, []string{}
	for _, d := range bundle.Documents {
		kinds[d.Resource.Key] = d.Resource.Kind
	}
	for _, ref := range bundle.Fleet.Adopt {
		if id := ref.identity(kinds[ref.Key]); id != "" && kind(kinds[ref.Key]) {
			ids = append(ids, id)
		}
	}
	return ids
}

// validateAdoptions sorts the bindings and requires each to name one present
// document and one distinct live resource.
func validateAdoptions(refs []AdoptRef, documents []Document) error {
	present := map[string]string{}
	for _, d := range documents {
		if d.Resource.DesiredState == "present" {
			present[d.Resource.Key] = d.Resource.Kind
		}
	}
	keys, identities := map[string]bool{}, map[string]bool{}
	for _, ref := range refs {
		id := ref.identity(present[ref.Key])
		// An imported- key is derived from an identity, so it cannot name another.
		if id == "" || keys[ref.Key] || identities[id] || strings.HasPrefix(ref.Key, "imported-") {
			return invalid()
		}
		keys[ref.Key], identities[id] = true, true
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Key < refs[j].Key })
	return nil
}

// adopt overlays the requested bindings on the persisted keys and returns the
// resources they newly bind. A binding an apply already made is satisfied. A key
// or resource bound elsewhere is refused, because a binding never moves.
func (keys persistedKeys) adopt(refs []AdoptRef, documents []Document) (map[string]bool, error) {
	adopting := map[string]bool{}
	if len(refs) == 0 {
		return adopting, nil
	}
	kinds := map[string]string{}
	for _, d := range documents {
		kinds[d.Resource.Key] = d.Resource.Kind
	}
	taken := map[string]bool{}
	for _, key := range keys {
		taken[key] = true
	}
	for _, ref := range refs {
		id := ref.identity(kinds[ref.Key])
		if id == "" {
			return nil, invalid()
		}
		identity := resourceClass(kinds[ref.Key]) + "\x00" + id
		bound, ok := keys[identity]
		if ok && bound == ref.Key {
			continue
		}
		if ok || taken[ref.Key] {
			return nil, failure("identity-kind-conflict")
		}
		keys[identity] = ref.Key
		adopting[id] = true
	}
	return adopting, nil
}

// staleAdoption reports a reviewed adoption or profile assignment whose group,
// profile or claim has since been deleted, moved or bound. The plan was valid
// when it was reviewed, so it is stale.
func staleAdoption(refs []AdoptRef, err error) error {
	var reference GitReferenceRefusal
	if errors.As(err, &reference) {
		return failure("stale-plan")
	}
	var refusal Error
	if len(refs) > 0 && errors.As(err, &refusal) && (refusal.Code == "not-found" || refusal.Code == "identity-kind-conflict") {
		return failure("stale-plan")
	}
	return err
}
