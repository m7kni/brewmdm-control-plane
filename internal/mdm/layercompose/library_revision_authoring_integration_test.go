package layercompose

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// libraryRevisionRow is one numbered revision of a library profile.
type libraryRevisionRow struct {
	ID        string
	Revision  int
	Reinstall bool
	Author    string
}

func readLibraryRevisions(t *testing.T, f agentProfileFixture, identifier string) []libraryRevisionRow {
	t.Helper()
	rows, err := f.h.AdminPool().Query(t.Context(), `SELECT profile_id::text, revision, reinstall, coalesce(author_user_id::text,'') FROM mdm_profile_library_revisions WHERE profile_identifier=$1 ORDER BY revision`, identifier)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []libraryRevisionRow
	for rows.Next() {
		var row libraryRevisionRow
		if err := rows.Scan(&row.ID, &row.Revision, &row.Reinstall, &row.Author); err != nil {
			t.Fatal(err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func libraryWiFi(t *testing.T, identifier, name string) []byte {
	t.Helper()
	return agentProfile(t, identifier, name, map[string]any{"PayloadType": "com.apple.wifi.managed", "SSID_STR": name, "EncryptionType": "None"})
}

// A file uploaded through the direct or the layered path is a library file:
// it is numbered, can be replaced from its page and is never numbered twice.
// #2888
func TestAuthoredRawUploadsJoinTheLibraryLineage(t *testing.T) {
	t.Parallel()
	for _, layered := range []bool{false, true} {
		name := "direct"
		if layered {
			name = "layered"
		}
		t.Run(name, func(t *testing.T) {
			f := newAgentProfileFixture(t, layered)
			ctx, session, _ := f.admit(t, f.owner)
			enrolment := f.target.String()
			identifier := "com.example.authored." + uuid.NewString()
			first := libraryWiFi(t, identifier, "Authored one")
			uploaded, err := f.service.Upload(ctx, session, enrolment, first, "authored-library-one-key")
			if err != nil {
				t.Fatal(err)
			}
			got := readLibraryRevisions(t, f, identifier)
			if len(got) != 1 || got[0].ID != uploaded.ProfileID || got[0].Revision != 1 || !got[0].Reinstall || got[0].Author != f.owner.UserID {
				t.Fatalf("a first authored upload is not library revision 1: %+v, want profile %s by %s", got, uploaded.ProfileID, f.owner.UserID)
			}
			// The same file again is not a new revision.
			if _, err := f.service.Upload(ctx, session, enrolment, first, "authored-library-one-again-key"); err != nil {
				t.Fatal(err)
			}
			if got := readLibraryRevisions(t, f, identifier); len(got) != 1 {
				t.Fatalf("the same file was numbered twice: %+v", got)
			}
			// A different file under the identifier is the next revision. It
			// reaches nothing by itself, so it asks for no reinstall.
			second, err := f.service.Upload(ctx, session, enrolment, libraryWiFi(t, identifier, "Authored two"), "authored-library-two-key")
			if err != nil {
				t.Fatal(err)
			}
			got = readLibraryRevisions(t, f, identifier)
			if len(got) != 2 || got[1].ID != second.ProfileID || got[1].Revision != 2 || got[1].Reinstall {
				t.Fatalf("a second authored file is not library revision 2: %+v, want profile %s", got, second.ProfileID)
			}
			// It can be replaced from the library page.
			replaced, err := f.service.Replace(ctx, session, uploaded.ProfileID, libraryWiFi(t, identifier, "Authored three"), 2, true, "authored-library-replace-key")
			if err != nil || replaced.Revision != 3 {
				t.Fatalf("replace an authored profile: %+v %v", replaced, err)
			}
		})
	}
}

// An Owner-issued agent credential imports and replaces library profiles
// exactly as the Owner does, attributed to the Owner.
// #2888
func TestAgentImportsAndReplacesLibraryProfiles(t *testing.T) {
	t.Parallel()
	f := newAgentProfileFixture(t, false)
	ctx, session, _ := f.admit(t, f.owner)
	identifier := "com.example.agent-library." + uuid.NewString()
	imported, err := f.service.Import(ctx, session, libraryWiFi(t, identifier, "Agent import"), "agent-library-import-key")
	if err != nil {
		t.Fatalf("agent import: %v", err)
	}
	if _, err := f.service.Import(ctx, session, libraryWiFi(t, identifier, "Different file"), "agent-library-import-key"); err == nil {
		t.Fatal("a different file under one key replayed the import")
	}
	replaced, err := f.service.Replace(ctx, session, imported.ProfileID, libraryWiFi(t, identifier, "Agent replace"), 1, false, "agent-library-replace-key")
	if err != nil || replaced.Revision != 2 || replaced.Reinstall || replaced.PreviousProfileID != imported.ProfileID {
		t.Fatalf("agent replace: %+v %v", replaced, err)
	}
	got := readLibraryRevisions(t, f, identifier)
	if len(got) != 2 || got[0].Author != f.owner.UserID || got[1].Author != f.owner.UserID {
		t.Fatalf("revisions are not attributed to the issuing Owner: %+v", got)
	}
	if _, err := f.service.Replace(ctx, session, imported.ProfileID, libraryWiFi(t, identifier, "Stale"), 1, true, "agent-library-stale-key"); err == nil {
		t.Fatal("an agent replaced a revision it had not seen")
	}
}

func TestAgentAssignsLibraryProfileToAllDevices(t *testing.T) {
	t.Parallel()
	f := newAgentProfileFixture(t, false)
	imported, err := f.service.Import(t.Context(), f.owner, libraryWiFi(t, "com.example.standing-library", "Standing library"), "standing-library-import")
	if err != nil {
		t.Fatal(err)
	}
	id, err := uuid.Parse(imported.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	authoring := NewAuthoring(f.h.ApplicationPool(), validator, nil)
	ctx, session, actor := f.admitFor(t, f.owner, "POST /api/v1/mdm/layer-assignments")
	created, err := authoring.Create(ctx, session, AssignmentInput{SelectorKind: "all-devices", DisplayName: "Standing library", LibraryProfileID: &id}, "standing-library-assignment")
	if err != nil || created.AssignmentID == uuid.Nil || created.Revision != 1 {
		t.Fatalf("admitted operations.create grant, all-devices + libraryProfileId: got %+v, %v; want first assignment revision", created, err)
	}
	var linked bool
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS (
  SELECT 1 FROM mdm_layer_assignment_revisions
  WHERE assignment_id=$1 AND revision=1 AND profile_id=$2 AND agent_use_id=$3
)`, created.AssignmentID, id, actor.UseID).Scan(&linked); err != nil || !linked {
		t.Fatalf("assignment revision does not pin the library profile and admitted use: %v", err)
	}
}
