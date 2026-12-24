package fleetconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestGitProfileReferenceAcrossTiers(t *testing.T) {
	t.Parallel()
	// profile-pilot from the effective preprod tree in testdata/git-overlay-proof.md.
	const assignment = "profile-pilot"
	pinned := gitLibraryProfileKey{payloadIdentifier: "test.example.profile", revision: 1}
	latest := gitLibraryProfileKey{payloadIdentifier: pinned.payloadIdentifier, revision: 2}
	content := sha256.Sum256([]byte("original fixture profile bytes"))
	changed := sha256.Sum256([]byte("different fixture profile bytes"))
	refs := map[string]gitProfileReference{assignment: {gitLibraryProfileKey: pinned, contentDigest: hex.EncodeToString(content[:])}}
	preprodID := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	prodID := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	newerID := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	for _, tc := range []struct {
		name string
		id   uuid.UUID
	}{{"preprod", preprodID}, {"prod after promotion", prodID}} {
		t.Run(tc.name, func(t *testing.T) {
			rows := []gitLibraryProfileRevision{
				// Even identical bytes at a later revision cannot satisfy the pin.
				{gitLibraryProfileKey: latest, profileID: newerID, rawSHA256: content[:]},
				{gitLibraryProfileKey: pinned, profileID: tc.id, rawSHA256: content[:]},
			}
			got, err := resolveGitProfileReferences(refs, rows)
			if err != nil || !maps.Equal(got, map[string]uuid.UUID{assignment: tc.id}) {
				t.Fatalf("resolved = %v, %v; want only %s at local ID %s", got, err, assignment, tc.id)
			}
		})
	}

	prodRows := []gitLibraryProfileRevision{
		{gitLibraryProfileKey: pinned, profileID: prodID, rawSHA256: changed[:]},
		{gitLibraryProfileKey: latest, profileID: newerID, rawSHA256: content[:]},
	}
	// Before promotion, neither base nor prod lists profile-pilot. Prod's
	// library may already contain it, but omission must not resolve anything.
	got, err := resolveGitProfileReferences(nil, prodRows)
	if err != nil || len(got) != 0 {
		t.Fatalf("omitted assignment became managed: %v, %v", got, err)
	}
	assertGitProfileRefusal(t, refs, prodRows, assignment, "library content digest mismatch")
}

func TestGitProfileReferenceRefusals(t *testing.T) {
	t.Parallel()
	const assignment = "profile-pilot"
	key := gitLibraryProfileKey{payloadIdentifier: "test.example.profile", revision: 1}
	content := sha256.Sum256([]byte("fixture bytes"))
	ref := gitProfileReference{gitLibraryProfileKey: key, contentDigest: hex.EncodeToString(content[:])}
	row := gitLibraryProfileRevision{gitLibraryProfileKey: key, profileID: uuid.New(), rawSHA256: content[:]}
	other := row
	other.payloadIdentifier = "test.example.other-profile"
	other.profileID = uuid.New()
	baseline := gitProfileReference{gitLibraryProfileKey: other.gitLibraryProfileKey, contentDigest: ref.contentDigest}
	later := row
	later.revision++
	later.profileID = uuid.New()
	duplicate := row
	duplicate.profileID = uuid.New()
	incomplete := row
	incomplete.rawSHA256 = nil
	for _, tc := range []struct {
		name   string
		digest string
		rows   []gitLibraryProfileRevision
		reason string
	}{
		{"missing desired digest", "", []gitLibraryProfileRevision{row}, "invalid library reference"},
		{"malformed desired digest", strings.Repeat("z", sha256.Size*2), []gitLibraryProfileRevision{row}, "invalid library reference"},
		{"same digest and revision for a different identifier", ref.contentDigest, nil, "library revision not found"},
		{"same digest and identifier for a different revision", ref.contentDigest, []gitLibraryProfileRevision{later}, "library revision not found"},
		{"same identity in multiple local rows", ref.contentDigest, []gitLibraryProfileRevision{row, duplicate}, "ambiguous library revision"},
		{"missing observed digest", ref.contentDigest, []gitLibraryProfileRevision{incomplete}, "incomplete library revision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A successful earlier match must not escape as a partial result.
			refs := map[string]gitProfileReference{
				"baseline": baseline,
				assignment: {gitLibraryProfileKey: ref.gitLibraryProfileKey, contentDigest: tc.digest},
			}
			rows := append([]gitLibraryProfileRevision{other}, tc.rows...)
			assertGitProfileRefusal(t, refs, rows, assignment, tc.reason)
		})
	}
}

func assertGitProfileRefusal(t *testing.T, refs map[string]gitProfileReference, rows []gitLibraryProfileRevision, assignment, reason string) {
	t.Helper()
	got, err := resolveGitProfileReferences(refs, rows)
	want := `profile assignment "` + assignment + `": ` + reason
	if got != nil || err == nil || err.Error() != want {
		t.Fatalf("resolved = %v, %v; want no bindings and %q", got, err, want)
	}
}
