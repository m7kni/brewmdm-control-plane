package fleetconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// gitLibraryProfileKey describes a numbered library row, not its contents.
type gitLibraryProfileKey struct {
	payloadIdentifier string
	revision          int32
}

type gitProfileReference struct {
	gitLibraryProfileKey
	contentDigest string // Lower-case hex SHA-256 of the original library bytes.
}

type gitLibraryProfileRevision struct {
	gitLibraryProfileKey
	profileID uuid.UUID
	rawSHA256 []byte // raw_sha256 of the exact numbered library row.
}

// resolveGitProfileReferences takes only the effective assignments for one
// environment and the target's observed library rows. The caller must obtain
// those observations from the same snapshot as any later plan. Omitted keys
// have no result, and a refusal returns no resolved IDs, even for prior matches.
func resolveGitProfileReferences(refs map[string]gitProfileReference, rows []gitLibraryProfileRevision) (map[string]uuid.UUID, error) {
	resolved := make(map[string]uuid.UUID, len(refs))
	if len(refs) == 0 {
		return resolved, nil
	}
	byKey := make(map[gitLibraryProfileKey][]gitLibraryProfileRevision)
	for _, row := range rows {
		key := row.gitLibraryProfileKey
		byKey[key] = append(byKey[key], row)
	}
	for _, assignment := range slices.Sorted(maps.Keys(refs)) {
		if !validKey(assignment) || canonicalid.Valid(assignment) || strings.HasPrefix(assignment, "imported-") {
			return nil, invalid()
		}
		ref := refs[assignment]
		if strings.TrimSpace(ref.payloadIdentifier) == "" || ref.revision <= 0 || !digestPattern.MatchString(ref.contentDigest) {
			return nil, fmt.Errorf("profile assignment %q: invalid library reference", assignment)
		}
		matches := byKey[ref.gitLibraryProfileKey]
		switch len(matches) {
		case 0:
			return nil, fmt.Errorf("profile assignment %q: library revision not found", assignment)
		case 1:
			// The digest attests the numbered row; it does not select another row.
			row := matches[0]
			if row.profileID == uuid.Nil || len(row.rawSHA256) != sha256.Size {
				return nil, fmt.Errorf("profile assignment %q: incomplete library revision", assignment)
			}
			if hex.EncodeToString(row.rawSHA256) != ref.contentDigest {
				return nil, fmt.Errorf("profile assignment %q: library content digest mismatch", assignment)
			}
			resolved[assignment] = row.profileID
		default:
			return nil, fmt.Errorf("profile assignment %q: ambiguous library revision", assignment)
		}
	}
	return resolved, nil
}
