package cohort

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// claim assigns the fixture's profile through a layer.
func (f *directWithdrawal) claim(t *testing.T, input layercompose.AssignmentInput) uuid.UUID {
	t.Helper()
	input.DisplayName, input.ProfileRaw = "Layer claim", f.raw
	claim, err := f.author().Create(t.Context(), f.owner, input, "withdraw-layer-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	return claim.AssignmentID
}

func (f *directWithdrawal) author() *layercompose.Authoring {
	return f.service.materializer.Profiles
}

func (f *directWithdrawal) deviceClaim(t *testing.T) uuid.UUID {
	t.Helper()
	return f.claim(t, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: f.mac(t, false)})
}

func (f *directWithdrawal) groupClaim(t *testing.T) uuid.UUID {
	t.Helper()
	group, digest := uuid.New(), sha256.Sum256([]byte("withdraw layers"))
	if err := storepkg.WithTx(t.Context(), f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$1::uuid::text,0,$2,clock_timestamp(),clock_timestamp())`, group, f.owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$1::uuid::text,$2,$3,clock_timestamp())`, group, digest[:], f.owner.UserID); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `UPDATE device_groups SET current_revision=1 WHERE id=$1`, group)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.author().SetGroupPriority(t.Context(), f.owner, group, 10, "withdraw-layer-priority-"+group.String()); err != nil {
		t.Fatal(err)
	}
	return f.claim(t, layercompose.AssignmentInput{SelectorKind: "group", GroupID: group})
}

// fileVault makes the FileVault editor own a claim.
func (f *directWithdrawal) fileVault(t *testing.T, claim, mac uuid.UUID) {
	t.Helper()
	f.exec(t, `INSERT INTO mdm_profile_documents(id,enrolment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,$4,$5,$6,'filevault')`, uuid.New(), mac, claim, f.identifier, uuid.New(), uuid.New())
}

func (f *directWithdrawal) claimedMac(t *testing.T, claim uuid.UUID) uuid.UUID {
	t.Helper()
	var mac uuid.UUID
	if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT enrolment_id FROM mdm_layer_assignments WHERE id=$1`, claim).Scan(&mac); err != nil {
		t.Fatal(err)
	}
	return mac
}

// The kinds of layer claim that can hold a profile.
var layerClaims = []struct {
	name string
	make func(*directWithdrawal, *testing.T) uuid.UUID
}{
	{"one Mac", (*directWithdrawal).deviceClaim},
	{"one Mac, gone", func(f *directWithdrawal, t *testing.T) uuid.UUID {
		claim := f.deviceClaim(t)
		f.exec(t, directProfileStates[5].prepare, f.claimedMac(t, claim))
		return claim
	}},
	{"one Mac, FileVault", func(f *directWithdrawal, t *testing.T) uuid.UUID {
		claim := f.deviceClaim(t)
		f.fileVault(t, claim, f.claimedMac(t, claim))
		return claim
	}},
	{"a group", (*directWithdrawal).groupClaim},
}

func TestWithdrawAllStatementsDoNotGrowWithLayerClaims(t *testing.T) {
	t.Parallel()
	const few, many = 2, 5
	measure := func(t *testing.T, each int) map[string]int {
		f := newDirectWithdrawal(t)
		for _, kind := range layerClaims {
			for range each {
				kind.make(f, t)
			}
		}
		result, _ := f.withdraw(t, f.profile)
		if want := (WithdrawalCounts{Layer: each * len(layerClaims)}); result.Withdrawn != want {
			t.Fatalf("withdrawn %+v, want %+v", result.Withdrawn, want)
		}
		return f.tally.take()
	}
	var small, large map[string]int
	t.Run("few", func(t *testing.T) { small = measure(t, few) })
	t.Run("many", func(t *testing.T) { large = measure(t, many) })
	if small == nil || large == nil {
		t.Fatal("the withdrawals did not finish")
	}
	t.Logf("layer claims: %d statements for %d claims of each kind, %d for %d", tallyTotal(small), few, tallyTotal(large), many)
	grown := 0
	for sql, count := range large {
		if more := count - small[sql]; more > 0 {
			grown += more
			t.Logf("  +%d %.140s", more, sql)
		}
	}
	if grown > 0 {
		t.Errorf("layer claim withdrawal: %d more statements for %d claims of each kind than for %d", grown, many, few)
	}
}

// claimLeft is everything a retraction leaves for one claim, without the ids,
// times and digests that differ between two claims.
func (f *directWithdrawal) claimLeft(t *testing.T, claim uuid.UUID) map[string]any {
	t.Helper()
	var raw []byte
	if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT jsonb_build_object(
 'claim',(SELECT to_jsonb(a)-'{id,enrolment_id,group_id,live_group_id,created_at}'::text[] FROM mdm_layer_assignments a WHERE a.id=$1),
 'revisions',(SELECT jsonb_agg(to_jsonb(r)-'{assignment_id,profile_id,idempotency_digest,request_fingerprint,created_at}'::text[]||jsonb_build_object('has_profile',r.profile_id IS NOT NULL) ORDER BY r.revision) FROM mdm_layer_assignment_revisions r WHERE r.assignment_id=$1),
 'triggers',(SELECT jsonb_agg(jsonb_build_object('kind',q.kind,'same_mac',q.enrolment_id IS NOT DISTINCT FROM a.enrolment_id,'same_group',q.group_id IS NOT DISTINCT FROM a.group_id) ORDER BY q.id) FROM mdm_layer_triggers q JOIN mdm_layer_assignments a ON a.id=q.assignment_id WHERE q.assignment_id=$1),
 'group slot',(SELECT count(*) FROM mdm_layer_group_claims WHERE assignment_id=$1),
 'audit',(SELECT jsonb_agg(event_type ORDER BY event_type) FROM audit_events WHERE subject_id=$1))`, claim).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var found map[string]any
	if err := json.Unmarshal(raw, &found); err != nil {
		t.Fatal(err)
	}
	return found
}

// Withdrawing a profile leaves for each layer claim exactly what retracting that
// claim alone leaves.
func TestWithdrawAllLeavesWhatAnOrdinaryRetractionLeaves(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	kinds := append(layerClaims[:0:0], layerClaims...)
	kinds = append(kinds, struct {
		name string
		make func(*directWithdrawal, *testing.T) uuid.UUID
	}{"every device", func(f *directWithdrawal, t *testing.T) uuid.UUID {
		return f.claim(t, layercompose.AssignmentInput{SelectorKind: "all-devices"})
	}})
	alone, together := map[string]map[string]any{}, map[string]uuid.UUID{}
	for _, kind := range kinds {
		claim := kind.make(f, t)
		if _, err := f.author().Revise(t.Context(), f.owner, claim, layercompose.RevisionInput{State: "retracted"}, "withdraw-layer-alone-"+uuid.NewString()); err != nil {
			t.Fatalf("%s: %v", kind.name, err)
		}
		alone[kind.name], together[kind.name] = f.claimLeft(t, claim), kind.make(f, t)
	}
	if result, _ := f.withdraw(t, f.profile); result.Withdrawn != (WithdrawalCounts{Layer: len(kinds)}) {
		t.Fatalf("withdrawn %+v", result.Withdrawn)
	}
	for _, kind := range kinds {
		requireSameLeft(t, kind.name, f.claimLeft(t, together[kind.name]), alone[kind.name])
	}
}

// One claim that may not be retracted refuses the whole withdrawal, and every
// claim stays as it was.
func TestWithdrawAllRefusesWithOneClaimItMayNotRetract(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	plain, group, vault := f.deviceClaim(t), f.groupClaim(t), f.deviceClaim(t)
	mac := f.claimedMac(t, vault)
	agent := seedIssuedGrant(t, f.h, f.owner.UserID)
	attempt := func(session auth.Session) error {
		preview, err := f.service.Preview(t.Context(), f.owner, f.profile)
		if err != nil {
			t.Fatal(err)
		}
		request := WithdrawalRequest{PayloadIdentifier: f.identifier, PreviewID: preview.ID}
		view, err := f.withdrawer.PreviewWithdrawal(t.Context(), f.owner, request)
		if err != nil {
			t.Fatal(err)
		}
		request.SetToken = view.SetToken
		ctx := t.Context()
		if session.AgentGrant != nil {
			ctx = audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), session.AgentGrant.UseID)
		}
		_, err = f.withdrawer.WithdrawAll(ctx, session, request, "withdraw-layer-refusal-"+uuid.NewString())
		return err
	}
	const document = `INSERT INTO mdm_profile_documents(id,enrolment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES(gen_random_uuid(),$1,$2,'com.example.withdrawal.direct',gen_random_uuid(),gen_random_uuid(),'filevault')`
	const undocument = `DELETE FROM mdm_profile_documents WHERE enrolment_id=$1 AND layer_assignment_id=$2`
	types := func(value string) string {
		return `UPDATE mdm_profiles SET payload_types=` + value + ` WHERE $1::uuid IS NOT NULL AND id=(SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$2 AND revision=1)`
	}
	for _, refusal := range []struct {
		name          string
		session       auth.Session
		claim         uuid.UUID
		prepare, undo []string
		want          error
	}{
		{"the credential of a former Owner and a FileVault claim", agent, vault,
			[]string{document, `UPDATE access_assignments SET role='operator' WHERE $1::uuid IS NOT NULL AND $2::uuid IS NOT NULL AND user_id='` + f.owner.UserID + `'`},
			[]string{undocument, `UPDATE access_assignments SET role='owner' WHERE $1::uuid IS NOT NULL AND $2::uuid IS NOT NULL AND user_id='` + f.owner.UserID + `'`}, ErrForbidden},
		{"a FileVault claim on a group", f.owner, group, []string{document}, []string{undocument}, ErrBlocked},
		{"a FileVault claim on a device that is not a Mac", f.owner, vault,
			[]string{document, `UPDATE mdm_devices SET operating_system='iOS' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1) AND $2::uuid IS NOT NULL`},
			[]string{undocument, `UPDATE mdm_devices SET operating_system='macOS' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1) AND $2::uuid IS NOT NULL`}, ErrForbidden},
		{"a profile that manages the Mac", f.owner, vault, []string{types(`ARRAY['com.apple.mdm']`)}, []string{types(`ARRAY['com.apple.applicationaccess']`)}, ErrBlocked},
	} {
		for _, sql := range refusal.prepare {
			f.exec(t, sql, mac, refusal.claim)
		}
		if err := attempt(refusal.session); !errors.Is(err, refusal.want) {
			t.Errorf("%s: %v, want %v", refusal.name, err, refusal.want)
		}
		for _, sql := range refusal.undo {
			f.exec(t, sql, mac, refusal.claim)
		}
		for _, claim := range []uuid.UUID{plain, group, vault} {
			if left := f.claimLeft(t, claim); left["claim"].(map[string]any)["current_revision"] != float64(1) || len(left["revisions"].([]any)) != 1 {
				t.Fatalf("%s: the refused withdrawal left %v", refusal.name, left)
			}
		}
	}
	// A second FileVault claim on the Mac has to be settled first.
	f.fileVault(t, vault, mac)
	other := f.raw
	f.raw = restrictionsProfile(t, "com.example.withdrawal.other", "allowAirDrop")
	second := f.claim(t, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: mac})
	f.raw = other
	f.exec(t, types(`ARRAY['com.apple.MCX.FileVault2']`), mac, second)
	if err := attempt(f.owner); !errors.Is(err, ErrBlocked) {
		t.Errorf("a second FileVault claim: %v, want blocked", err)
	}
	f.exec(t, types(`ARRAY['com.apple.applicationaccess']`), mac, second)
	// The FileVault claim stays: a live Owner's credential may retract it.
	if err := attempt(agent); err != nil {
		t.Fatalf("withdrawal with nothing to refuse it: %v", err)
	}
	if n := withdrawalCount(t.Context(), t, f.h, `SELECT count(*) FROM mdm_layer_assignment_revisions WHERE state='retracted' AND agent_use_id=$1 AND actor_session_id IS NULL AND assignment_id=ANY($2)`, agent.AgentGrant.UseID, []uuid.UUID{plain, group, vault}); n != 3 {
		t.Errorf("revisions that name the agent's use = %d, want 3", n)
	}
}

func TestWithdrawAllReachesTwoThousandLayerClaims(t *testing.T) {
	t.Parallel()
	const fleet = 2000
	f := newDirectWithdrawal(t)
	f.copies(t, f.claimedMac(t, f.deviceClaim(t)), fleet-1)
	result, took := f.withdraw(t, f.profile)
	t.Logf("layer claims: withdrawn from %d Macs in %s, %d statements", result.Withdrawn.Layer, took.Round(time.Millisecond), tallyTotal(f.tally.take()))
	if result.Withdrawn != (WithdrawalCounts{Layer: fleet}) || result.PreviewedDevices != fleet {
		t.Fatalf("withdrawn %+v from %d, want all %d", result.Withdrawn, result.PreviewedDevices, fleet)
	}
	for sql, want := range map[string]int{
		`SELECT count(*) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE r.state='claim'`:               0,
		`SELECT count(*) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE r.state='retracted'`:           fleet,
		`SELECT count(DISTINCT q.enrolment_id) FROM mdm_layer_triggers q JOIN mdm_layer_assignments a ON a.id=q.assignment_id AND a.enrolment_id=q.enrolment_id WHERE q.kind='assignment'`: fleet,
	} {
		if got := withdrawalCount(t.Context(), t, f.h, sql); got != want {
			t.Errorf("%d rows, want %d: %s", got, want, sql)
		}
	}
}
