package cohort

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// TestLibraryRevisionReplacementKeepsOrReinstallsExistingTargets publishes
// one group workload through three revisions of a library profile. Revision 2
// is saved for newly assigned targets only: the target that holds revision 1
// keeps its exact grant and file, and a target that joins receives revision 2.
// Revision 3 is saved to reinstall on all: both targets move to it.
func TestLibraryRevisionReplacementKeepsOrReinstallsExistingTargets(t *testing.T) {
	t.Parallel()
	s, h, owner, _, existing := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(pool, s.profileValidator, nil)})
	identifier := "com.example.library." + uuid.NewString()
	revision := func(number int, reinstall bool, authorization string) (string, []byte) {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Privacy", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.TCC.configuration-profile-policy", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload", "PayloadUUID": uuid.NewString(), "Services": map[string]any{"AddressBook": []any{map[string]any{"Identifier": "com.example.app", "IdentifierType": "bundleID", "CodeRequirement": "identifier com.example.app", "Authorization": authorization}}}}}})
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.profileValidator.ValidateForLayer(raw)
		if err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,author_user_id)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload',$8)`, id, p.ProfileIdentifier, p.ProfileUUID, p.DisplayName, p.Raw, p.RawSHA256[:], p.PayloadTypes, owner.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)VALUES($1,$2,$3,$4,$5)`, id, identifier, number, reinstall, owner.UserID); err != nil {
			t.Fatal(err)
		}
		return id.String(), p.RawSHA256[:]
	}
	workload := Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}
	publish := func(source string) (Publication, Page, map[uuid.UUID]string) {
		t.Helper()
		preview, err := s.Preview(ctx, owner, Request{Workloads: []Proposal{{Workload: workload, SourceID: source}}})
		if err != nil || !preview.Publishable {
			t.Fatalf("preview of %s: %+v, err=%v", source, preview, err)
		}
		page, err := s.PreviewPage(ctx, owner, preview.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		publication, err := s.Publish(ctx, owner, preview.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		rows, err := pool.Query(ctx, `SELECT o.enrolment_id, o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, publication.ID)
		if err != nil {
			t.Fatal(err)
		}
		items := map[uuid.UUID]string{}
		for rows.Next() {
			var enrolment uuid.UUID
			var item string
			if err := rows.Scan(&enrolment, &item); err != nil {
				t.Fatal(err)
			}
			items[enrolment] = item
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if err := s.MaterialiseOne(ctx, item); err != nil {
				t.Fatal(err)
			}
		}
		return publication, page, items
	}
	decision := func(page Page, enrolment uuid.UUID) Decision {
		t.Helper()
		for _, item := range page.Items {
			if item.EnrolmentID == enrolment.String() {
				return item
			}
		}
		t.Fatalf("no decision for %s in %+v", enrolment, page.Items)
		return Decision{}
	}
	retained := func(d Decision) bool {
		for _, reason := range d.Reasons {
			if reason.Code == libraryRevisionRetainedReason {
				return true
			}
		}
		return false
	}
	claimed := func(enrolment uuid.UUID) []byte {
		t.Helper()
		var digest []byte
		if err := pool.QueryRow(ctx, `SELECT p.raw_sha256 FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
JOIN mdm_profiles p ON p.id=r.profile_id
WHERE a.cohort_workload_id=$1 AND a.enrolment_id=$2`, workload.ID, enrolment).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	head := func(enrolment uuid.UUID) (string, string) {
		t.Helper()
		var effective, source string
		if err := pool.QueryRow(ctx, `SELECT head.effective_revision_id::text, r.body #>> '{proposal,sourceId}' FROM mdm_cohort_target_heads head
JOIN mdm_cohort_desired_revisions r ON r.id=head.effective_revision_id
WHERE head.workload_id=$1 AND head.enrolment_id=$2 AND head.desired_present`, workload.ID, enrolment).Scan(&effective, &source); err != nil {
			t.Fatal(err)
		}
		return effective, source
	}
	desiredSource := func() string {
		t.Helper()
		var source string
		if err := pool.QueryRow(ctx, `SELECT r.body #>> '{proposal,sourceId}' FROM mdm_cohort_desired_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id WHERE h.workload_id=$1`, workload.ID).Scan(&source); err != nil {
			t.Fatal(err)
		}
		return source
	}

	first, firstDigest := revision(1, true, "Allow")
	if _, _, items := publish(first); len(items) != 1 || items[existing] == "" {
		t.Fatalf("revision 1 granted %v, want the existing target only", items)
	}
	if !bytes.Equal(claimed(existing), firstDigest) {
		t.Fatal("the existing target did not claim revision 1")
	}
	keptHead, keptSource := head(existing)

	// Newly assigned devices only.
	joined := additionalRoleTarget(t, h, owner, "server")
	second, secondDigest := revision(2, false, "Deny")
	_, page, items := publish(second)
	if d := decision(page, existing); d.Class != Included || d.Delta != Unchanged || d.DesiredRevision != d.PreviousRevision || !retained(d) {
		t.Fatalf("existing target was not kept on revision 1: %+v", d)
	}
	if d := decision(page, joined); d.Class != Included || d.Delta == Unchanged || retained(d) {
		t.Fatalf("joining target was not given revision 2: %+v", d)
	}
	if len(items) != 1 || items[joined] == "" {
		t.Fatalf("revision 2 granted %v, want the joining target only", items)
	}
	if effective, source := head(existing); effective != keptHead || source != keptSource || source != first {
		t.Fatalf("existing target head moved to %s (%s), want %s (%s)", effective, source, keptHead, first)
	}
	if !bytes.Equal(claimed(existing), firstDigest) || !bytes.Equal(claimed(joined), secondDigest) {
		t.Fatal("claims do not hold revision 1 on the existing target and revision 2 on the joining target")
	}
	if got := desiredSource(); got != second {
		t.Fatalf("workload desired source %s, want revision 2 %s", got, second)
	}

	// Reinstall on all assigned devices.
	third, thirdDigest := revision(3, true, "Allow")
	_, page, items = publish(third)
	for _, enrolment := range []uuid.UUID{existing, joined} {
		if d := decision(page, enrolment); d.Class != Included || d.Delta == Unchanged || retained(d) {
			t.Fatalf("target %s was not moved to revision 3: %+v", enrolment, d)
		}
		if items[enrolment] == "" || !bytes.Equal(claimed(enrolment), thirdDigest) {
			t.Fatalf("target %s does not claim revision 3 (items %v)", enrolment, items)
		}
		if _, source := head(enrolment); source != third {
			t.Fatalf("target %s head source %s, want revision 3 %s", enrolment, source, third)
		}
	}
}

// TestLibraryReplaceMatchesWorkloadsByLineageNotIdentifier proves that
// replacing a library profile reports only active group workloads and standing
// assignments on an earlier numbered revision of that profile's lineage: a
// workload referencing an unnumbered row that merely shares PayloadIdentifier
// is excluded, and replaying an earlier replacement does not report assignments
// that have already moved to a later revision.
func TestLibraryReplaceMatchesWorkloadsByLineageNotIdentifier(t *testing.T) {
	t.Parallel()
	s, h, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	authoring := layercompose.NewAuthoring(pool, s.profileValidator, nil)
	s.WithMaterializer(Materializer{Profiles: authoring})
	profileService, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), s.profileValidator)
	if err != nil {
		t.Fatal(err)
	}
	additionalRoleTarget(t, h, owner, "laptop")
	identifier := "com.example.lineage." + uuid.NewString()
	makeProfile := func(name string, allowCamera bool) []byte {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
			"PayloadUUID": uuid.NewString(), "PayloadDisplayName": name,
			"PayloadContent": []any{map[string]any{
				"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1,
				"PayloadIdentifier": identifier + ".restrictions", "PayloadUUID": uuid.NewString(),
				"allowCamera": allowCamera,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	publishWorkload := func(w Workload, source string) {
		t.Helper()
		preview, err := s.Preview(ctx, owner, Request{Workloads: []Proposal{{Workload: w, SourceID: source}}})
		if err != nil || !preview.Publishable {
			t.Fatalf("preview of workload %s source %s: %+v, err=%v", w.ID, source, preview, err)
		}
		if _, err := s.Publish(ctx, owner, preview.ID, ""); err != nil {
			t.Fatalf("publish workload %s: %v", w.ID, err)
		}
	}

	rev1, err := profileService.Import(ctx, owner, makeProfile("Lineage one", false), "lineage-import-key-01")
	if err != nil {
		t.Fatalf("import revision 1: %v", err)
	}
	unnumberedRaw := makeProfile("Unnumbered copy", true)
	unnumberedProfile, err := s.profileValidator.ValidateForLayer(unnumberedRaw)
	if err != nil {
		t.Fatal(err)
	}
	unnumberedID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, unnumberedID, unnumberedProfile.ProfileIdentifier, unnumberedProfile.ProfileUUID, unnumberedProfile.DisplayName, unnumberedProfile.Raw, unnumberedProfile.RawSHA256[:], unnumberedProfile.PayloadTypes); err != nil {
		t.Fatal(err)
	}

	lineageWorkload := Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}
	unnumberedWorkload := Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"laptop"}}
	publishWorkload(lineageWorkload, rev1.ProfileID)
	publishWorkload(unnumberedWorkload, unnumberedID.String())

	rev1UUID := uuid.MustParse(rev1.ProfileID)
	platform := "ios"
	standing, err := authoring.Create(ctx, owner, layercompose.AssignmentInput{
		SelectorKind: "all-devices", Platform: &platform, DisplayName: "Standing lineage", LibraryProfileID: &rev1UUID,
	}, "lineage-standing-create-01")
	if err != nil {
		t.Fatalf("create standing assignment: %v", err)
	}

	rev2Raw := makeProfile("Lineage two", true)
	rep2, err := profileService.Replace(ctx, owner, rev1.ProfileID, rev2Raw, 1, false, "lineage-replace-two-key-01")
	if err != nil {
		t.Fatalf("replace revision 2: %v", err)
	}
	if !slices.Equal(rep2.Workloads, []string{lineageWorkload.ID}) {
		t.Fatalf("revision 2 workloads = %v, want only lineage workload [%s] (unnumbered workload %s shares PayloadIdentifier but is outside lineage)", rep2.Workloads, lineageWorkload.ID, unnumberedWorkload.ID)
	}
	if !slices.Equal(rep2.StandingAssignments, []string{standing.AssignmentID.String()}) {
		t.Fatalf("revision 2 standing assignments = %v, want [%s]", rep2.StandingAssignments, standing.AssignmentID)
	}

	rep3, err := profileService.Replace(ctx, owner, rep2.ProfileID, makeProfile("Lineage three", false), 2, true, "lineage-replace-three-key")
	if err != nil {
		t.Fatalf("replace revision 3: %v", err)
	}
	publishWorkload(lineageWorkload, rep3.ProfileID)
	rev3UUID := uuid.MustParse(rep3.ProfileID)
	if _, err := authoring.Revise(ctx, owner, standing.AssignmentID, layercompose.RevisionInput{State: "claim", LibraryProfileID: &rev3UUID}, "lineage-standing-repin-03"); err != nil {
		t.Fatalf("repin standing assignment to revision 3: %v", err)
	}

	// Replaying revision 2 must not report assignments already on revision 3.
	replay2, err := profileService.Replace(ctx, owner, rev1.ProfileID, rev2Raw, 1, false, "lineage-replace-two-key-01")
	if err != nil {
		t.Fatalf("replay revision 2: %v", err)
	}
	if len(replay2.Workloads) != 0 {
		t.Fatalf("replay of revision 2 reported workloads %v already at a later revision or outside lineage, want none", replay2.Workloads)
	}
	if len(replay2.StandingAssignments) != 0 {
		t.Fatalf("replay of revision 2 reported standing assignments %v already at revision 3, want none", replay2.StandingAssignments)
	}
}

// TestCohortProfileMaterialisationSkipsLibraryLockAndRevisionNumbering proves
// that cohort profile materialisation (create and revise) neither numbers its
// per-target copies as library revisions nor serialises on the library profile
// identifier advisory lock.
func TestCohortProfileMaterialisationSkipsLibraryLockAndRevisionNumbering(t *testing.T) {
	t.Parallel()
	s, h, owner, _, existing := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(pool, s.profileValidator, nil)})
	second := additionalRoleTarget(t, h, owner, "server")
	identifier := "com.example.cohort-materialise." + uuid.NewString()

	seedUnnumbered := func(name string, allowCamera bool) uuid.UUID {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
			"PayloadUUID": uuid.NewString(), "PayloadDisplayName": name,
			"PayloadContent": []any{map[string]any{
				"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1,
				"PayloadIdentifier": identifier + ".restrictions", "PayloadUUID": uuid.NewString(),
				"allowCamera": allowCamera,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.profileValidator.ValidateForLayer(raw)
		if err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, id, p.ProfileIdentifier, p.ProfileUUID, p.DisplayName, p.Raw, p.RawSHA256[:], p.PayloadTypes); err != nil {
			t.Fatal(err)
		}
		return id
	}
	publishOutbox := func(w Workload, source uuid.UUID) map[uuid.UUID]string {
		t.Helper()
		preview, err := s.Preview(ctx, owner, Request{Workloads: []Proposal{{Workload: w, SourceID: source.String()}}})
		if err != nil || !preview.Publishable {
			t.Fatalf("preview of %s: %+v, err=%v", source, preview, err)
		}
		publication, err := s.Publish(ctx, owner, preview.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		rows, err := pool.Query(ctx, `SELECT o.enrolment_id, o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, publication.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		items := map[uuid.UUID]string{}
		for rows.Next() {
			var enrolment uuid.UUID
			var item string
			if err := rows.Scan(&enrolment, &item); err != nil {
				t.Fatal(err)
			}
			items[enrolment] = item
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return items
	}
	holdIdentifierLock := func() pgx.Tx {
		t.Helper()
		holder, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		lockHash := sha256.Sum256([]byte("brewmdm.mdm-library-profile-identifier/v1\x00" + identifier))
		if _, err := holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, hex.EncodeToString(lockHash[:])); err != nil {
			_ = holder.Rollback(ctx)
			t.Fatal(err)
		}
		return holder
	}
	assertMaterialised := func(item string) {
		t.Helper()
		var state string
		if err := pool.QueryRow(ctx, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state); err != nil || state != "materialised" {
			t.Fatalf("outbox item %s state = %q, err = %v; want materialised", item, state, err)
		}
	}

	firstSource := seedUnnumbered("Cohort materialise one", false)
	workload := Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}
	items := publishOutbox(workload, firstSource)
	if len(items) != 2 || items[existing] == "" || items[second] == "" {
		t.Fatalf("initial publish outbox = %v, want both targets", items)
	}

	if err := s.MaterialiseOne(ctx, items[second]); err != nil {
		t.Fatalf("materialise first target: %v", err)
	}
	assertMaterialised(items[second])
	var numbered int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_library_revisions WHERE profile_identifier=$1`, identifier).Scan(&numbered); err != nil {
		t.Fatal(err)
	}
	if numbered != 0 {
		t.Errorf("cohort materialisation numbered %d per-target copy rows as library revisions, want 0", numbered)
	}

	holder := holdIdentifierLock()
	defer func() { _ = holder.Rollback(ctx) }()
	shortCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := s.MaterialiseOne(shortCtx, items[existing])
	cancel()
	if rbErr := holder.Rollback(ctx); rbErr != nil {
		t.Fatal(rbErr)
	}
	if err != nil {
		t.Fatalf("cohort create materialisation serialised on the identifier lock: %v", err)
	}
	assertMaterialised(items[existing])

	// Exercise the revise materialisation path while the identifier lock is held.
	secondSource := seedUnnumbered("Cohort materialise two", true)
	items = publishOutbox(workload, secondSource)
	if len(items) != 2 || items[existing] == "" || items[second] == "" {
		t.Fatalf("revise publish outbox = %v, want both targets", items)
	}
	holder2 := holdIdentifierLock()
	defer func() { _ = holder2.Rollback(ctx) }()
	shortCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
	err = s.MaterialiseOne(shortCtx, items[existing])
	cancel()
	if rbErr := holder2.Rollback(ctx); rbErr != nil {
		t.Fatal(rbErr)
	}
	if err != nil {
		t.Fatalf("cohort revise materialisation serialised on the identifier lock: %v", err)
	}
	assertMaterialised(items[existing])
	if err := s.MaterialiseOne(ctx, items[second]); err != nil {
		t.Fatalf("materialise revised second target: %v", err)
	}
	assertMaterialised(items[second])
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_library_revisions WHERE profile_identifier=$1`, identifier).Scan(&numbered); err != nil {
		t.Fatal(err)
	}
	if numbered != 0 {
		t.Fatalf("cohort revise materialisation numbered %d per-target copy rows as library revisions, want 0", numbered)
	}
}
