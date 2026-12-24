package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const withdrawalAckReason = "Named maintenance window for this withdrawal"

// directDeadlineFixture assigns an earlier and a later update policy of one OS
// version to one device. Withdrawing the earlier one would move the effective
// deadline later, which needs an acknowledgement.
type directDeadlineFixture struct {
	service    *Service
	h          *testdb.Harness
	owner      auth.Session
	engine     *declarative.PostgresEngine
	withdrawer *Withdrawer
	device     uuid.UUID
	earlier    uuid.UUID
	later      uuid.UUID
}

func newDirectDeadlineFixture(t *testing.T) directDeadlineFixture {
	t.Helper()
	service, h, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	f := directDeadlineFixture{service: service, h: h, owner: owner, engine: engine, withdrawer: withdrawer}
	f.device = withdrawalDevice(t, h, owner, "server")
	f.earlier = updatePolicyDeclaration(t, h, "2026-12-01T18:00:00")
	f.later = updatePolicyDeclaration(t, h, "2026-12-20T18:00:00")
	if err = engine.Assign(ctx, f.earlier, f.device); err != nil {
		t.Fatal(err)
	}
	// The engine refuses a second competing enforcement, so the later policy is
	// seeded as an existing assignment, as in the cohort-grant test.
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id)VALUES($1,$2,$3)`, uuid.New(), f.later, f.device); err != nil {
		t.Fatal(err)
	}
	return f
}

// cohortPreview mints the single-use cohort preview a withdrawal spends.
func (f directDeadlineFixture) cohortPreview(t *testing.T, session auth.Session, declaration uuid.UUID) string {
	t.Helper()
	preview, err := f.service.Preview(t.Context(), session, Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: UpdateWorkload, Roles: []string{"server"}}, SourceID: declaration.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	return preview.ID
}

func (f directDeadlineFixture) acknowledgements(extensions []updateenforcement.Extension, fingerprint string) []updateenforcement.Acknowledgement {
	var acks []updateenforcement.Acknowledgement
	for _, extension := range extensions {
		acks = append(acks, updateenforcement.Acknowledgement{Extension: extension, Reason: withdrawalAckReason, MutationFingerprint: fingerprint})
	}
	return acks
}

func assertNothingWithdrawn(ctx context.Context, t *testing.T, h *testdb.Harness, declaration uuid.UUID) {
	t.Helper()
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1)*100+(SELECT count(*) FROM mdm_configuration_withdrawal_receipts)*10+(SELECT count(*) FROM mdm_update_deadline_acknowledgements)`, declaration); got != 100 {
		t.Fatalf("a refused withdrawal changed state: assignments*100+receipts*10+acknowledgements=%d", got)
	}
}

// The withdrawal preview names the update-deadline obligations the withdrawal
// would create, before any approval is asked for.
func TestWithdrawalPreviewNamesTheUpdateDeadlineTargets(t *testing.T) {
	t.Parallel()
	f := newDirectDeadlineFixture(t)
	ctx := t.Context()
	view, err := f.withdrawer.PreviewWithdrawal(ctx, f.owner, WithdrawalRequest{DeclarationID: f.earlier.String()})
	if err != nil {
		t.Fatal(err)
	}
	want := updateenforcement.Extension{EnrolmentID: f.device.String(), Version: "27.1", Before: "2026-12-01T18:00:00", After: "2026-12-20T18:00:00"}
	if len(view.UpdateDeadlines) != 1 || view.UpdateDeadlines[0] != want {
		t.Fatalf("update deadlines=%+v, want %+v", view.UpdateDeadlines, want)
	}
	raw, err := json.Marshal(view)
	if err != nil || !strings.Contains(string(raw), `"updateDeadlines":[{"enrolmentId":"`+f.device.String()+`"`) {
		t.Fatalf("wire form=%s err=%v", raw, err)
	}
	// The later policy leaves the earlier deadline in force: nothing to name.
	view, err = f.withdrawer.PreviewWithdrawal(ctx, f.owner, WithdrawalRequest{DeclarationID: f.later.String()})
	if err != nil || view.UpdateDeadlines == nil || len(view.UpdateDeadlines) != 0 {
		t.Fatalf("no-obligation preview=%+v err=%v", view, err)
	}
	if raw, err = json.Marshal(view); err != nil || !strings.Contains(string(raw), `"updateDeadlines":[]`) {
		t.Fatalf("empty list must be an array: %s err=%v", raw, err)
	}
	// Reading changes nothing and spends nothing.
	assertNothingWithdrawn(ctx, t, f.h, f.earlier)
}

// Without an acknowledgement the withdrawal is refused whole with the existing
// deadline conflict (route 409), for a direct update-type unassign too.
func TestWithdrawAllWithoutAcknowledgementRefusesADirectDeadlineExtension(t *testing.T) {
	t.Parallel()
	f := newDirectDeadlineFixture(t)
	ctx := t.Context()
	previewID := f.cohortPreview(t, f.owner, f.earlier)
	_, err := withdrawCurrent(ctx, f.withdrawer, f.owner, WithdrawalRequest{DeclarationID: f.earlier.String(), PreviewID: previewID}, "withdraw-all-direct-deadline-1")
	var conflict *updateenforcement.Conflict
	if !errors.As(err, &conflict) || len(conflict.Required) != 1 || conflict.Required[0].EnrolmentID != f.device.String() || conflict.MutationFingerprint == "" {
		t.Fatalf("withdrawal without acknowledgement=%v, want the deadline-extension conflict", err)
	}
	assertNothingWithdrawn(ctx, t, f.h, f.earlier)
}

// With the exact acknowledgement the withdrawal proceeds, and the audit entry
// carries the acknowledgement count and its fingerprint, never the reason.
func TestWithdrawAllWithAcknowledgementProceedsAndAuditsValueFree(t *testing.T) {
	t.Parallel()
	f := newDirectDeadlineFixture(t)
	ctx := t.Context()
	previewID := f.cohortPreview(t, f.owner, f.earlier)
	request := WithdrawalRequest{DeclarationID: f.earlier.String(), PreviewID: previewID}
	view, err := f.withdrawer.PreviewWithdrawal(ctx, f.owner, request)
	if err != nil {
		t.Fatal(err)
	}
	request.SetToken = view.SetToken
	key := "withdraw-all-direct-deadline-2"
	_, err = f.withdrawer.WithdrawAll(ctx, f.owner, request, key)
	var conflict *updateenforcement.Conflict
	if !errors.As(err, &conflict) {
		t.Fatalf("challenge=%v", err)
	}
	if len(conflict.Required) != len(view.UpdateDeadlines) || conflict.Required[0] != view.UpdateDeadlines[0] {
		t.Fatalf("challenge %+v differs from the preview's %+v", conflict.Required, view.UpdateDeadlines)
	}
	request.DeadlineAcknowledgements = f.acknowledgements(conflict.Required, conflict.MutationFingerprint)
	result, err := f.withdrawer.WithdrawAll(ctx, f.owner, request, key)
	if err != nil || result.Withdrawn != (WithdrawalCounts{Direct: 1}) {
		t.Fatalf("acknowledged withdrawal=%+v err=%v", result, err)
	}
	if got := withdrawalCount(ctx, t, f.h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, f.earlier); got != 0 {
		t.Fatalf("withdrawn policy still assigned: %d", got)
	}
	if got := withdrawalCount(ctx, t, f.h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, f.later); got != 1 {
		t.Fatalf("the later policy changed: %d", got)
	}
	// The approval row exists once, with the reason and the exact obligation.
	var reason, before, after, fingerprint string
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT reason,before_deadline,after_deadline,mutation_fingerprint FROM mdm_update_deadline_acknowledgements WHERE enrolment_id=$1`, f.device).Scan(&reason, &before, &after, &fingerprint); err != nil || reason != withdrawalAckReason || before != "2026-12-01T18:00:00" || after != "2026-12-20T18:00:00" || fingerprint != conflict.MutationFingerprint {
		t.Fatalf("acknowledgement row reason=%q before=%q after=%q fingerprint=%q err=%v", reason, before, after, fingerprint, err)
	}
	// The audit data records that the withdrawal was acknowledged, value-free.
	var data []byte
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT data FROM audit_events WHERE event_type=$1`, string(audit.MDMConfigurationWithdrawn)).Scan(&data); err != nil {
		t.Fatal(err)
	}
	var recorded map[string]any
	if err = json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	if recorded["deadlineAcknowledgements"] != float64(1) || recorded["deadlineMutationFingerprint"] != conflict.MutationFingerprint {
		t.Fatalf("audit data=%s", data)
	}
	for _, leak := range []string{withdrawalAckReason, "2026-12", f.device.String()} {
		if strings.Contains(string(data), leak) {
			t.Fatalf("audit data holds a value %q: %s", leak, data)
		}
	}
	// A replay returns the stored result and spends nothing again.
	again, err := f.withdrawer.WithdrawAll(ctx, f.owner, request, key)
	if err != nil || again.ReceiptID != result.ReceiptID {
		t.Fatalf("replay=%+v err=%v", again, err)
	}
	if got := withdrawalCount(ctx, t, f.h, `SELECT count(*) FROM mdm_update_deadline_acknowledgements`); got != 1 {
		t.Fatalf("replay spent another acknowledgement: %d", got)
	}
}

// An unacknowledged withdrawal audits no acknowledgement field at all.
func TestWithdrawAllWithoutDeadlineObligationAuditsNoAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newDirectDeadlineFixture(t)
	ctx := t.Context()
	previewID := f.cohortPreview(t, f.owner, f.later)
	if _, err := withdrawCurrent(ctx, f.withdrawer, f.owner, WithdrawalRequest{DeclarationID: f.later.String(), PreviewID: previewID}, "withdraw-all-direct-deadline-3"); err != nil {
		t.Fatal(err)
	}
	var data []byte
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT data FROM audit_events WHERE event_type=$1`, string(audit.MDMConfigurationWithdrawn)).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "deadline") {
		t.Fatalf("audit data names a deadline acknowledgement that was never given: %s", data)
	}
}

// The approval is bound to the exact preview and set it was challenged on: it
// cannot be replayed onto another preview, a stale or edited extension, a
// blank reason, or an actor who may not acknowledge.
func TestWithdrawAllAcknowledgementIsBoundToItsPreviewAndExactObligation(t *testing.T) {
	t.Parallel()
	f := newDirectDeadlineFixture(t)
	ctx := t.Context()
	first := WithdrawalRequest{DeclarationID: f.earlier.String(), PreviewID: f.cohortPreview(t, f.owner, f.earlier)}
	view, err := f.withdrawer.PreviewWithdrawal(ctx, f.owner, first)
	if err != nil {
		t.Fatal(err)
	}
	first.SetToken = view.SetToken
	var challenge *updateenforcement.Conflict
	if _, err = f.withdrawer.WithdrawAll(ctx, f.owner, first, "withdraw-all-bound-key-1"); !errors.As(err, &challenge) {
		t.Fatalf("challenge=%v", err)
	}
	// A second preview of the same set: same configuration, new preview id.
	second := WithdrawalRequest{DeclarationID: f.earlier.String(), PreviewID: f.cohortPreview(t, f.owner, f.earlier), SetToken: view.SetToken}
	second.DeadlineAcknowledgements = f.acknowledgements(challenge.Required, challenge.MutationFingerprint)
	var replayed *updateenforcement.Conflict
	if _, err = f.withdrawer.WithdrawAll(ctx, f.owner, second, "withdraw-all-bound-key-2"); !errors.As(err, &replayed) || replayed.MutationFingerprint == challenge.MutationFingerprint {
		t.Fatalf("an acknowledgement replayed onto another preview=%v", err)
	}
	assertNothingWithdrawn(ctx, t, f.h, f.earlier)

	// The same preview with an altered obligation, or a blank reason, fails.
	edited := first
	edited.DeadlineAcknowledgements = f.acknowledgements(challenge.Required, challenge.MutationFingerprint)
	edited.DeadlineAcknowledgements[0].After = "2027-01-01T18:00:00"
	if _, err = f.withdrawer.WithdrawAll(ctx, f.owner, edited, "withdraw-all-bound-key-3"); !errors.As(err, &replayed) {
		t.Fatalf("an edited extension=%v", err)
	}
	blank := first
	blank.DeadlineAcknowledgements = f.acknowledgements(challenge.Required, challenge.MutationFingerprint)
	blank.DeadlineAcknowledgements[0].Reason = "   "
	if _, err = f.withdrawer.WithdrawAll(ctx, f.owner, blank, "withdraw-all-bound-key-4"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a blank reason=%v", err)
	}
	// Neither refusal withdrew anything or spent an approval.
	assertNothingWithdrawn(ctx, t, f.h, f.earlier)

	// A caller who may withdraw but not acknowledge is refused.
	operator := cohortSession(t, f.h, "operator")
	third := WithdrawalRequest{DeclarationID: f.earlier.String(), PreviewID: f.cohortPreview(t, operator, f.earlier)}
	operatorView, err := f.withdrawer.PreviewWithdrawal(ctx, operator, third)
	if err != nil {
		t.Fatal(err)
	}
	third.SetToken = operatorView.SetToken
	var operatorChallenge *updateenforcement.Conflict
	if _, err = f.withdrawer.WithdrawAll(ctx, operator, third, "withdraw-all-bound-key-5"); !errors.As(err, &operatorChallenge) {
		t.Fatalf("operator challenge=%v", err)
	}
	third.DeadlineAcknowledgements = f.acknowledgements(operatorChallenge.Required, operatorChallenge.MutationFingerprint)
	if _, err = f.withdrawer.WithdrawAll(ctx, operator, third, "withdraw-all-bound-key-5"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an operator acknowledging=%v, want forbidden", err)
	}
	assertNothingWithdrawn(ctx, t, f.h, f.earlier)

	// The exact acknowledgement on the challenged preview still works, once.
	first.DeadlineAcknowledgements = f.acknowledgements(challenge.Required, challenge.MutationFingerprint)
	if _, err = f.withdrawer.WithdrawAll(ctx, f.owner, first, "withdraw-all-bound-key-6"); err != nil {
		t.Fatal(err)
	}
	// The same idempotency key with a different body (the acknowledgements
	// dropped) is a mismatch, not a second withdrawal.
	reused := first
	reused.DeadlineAcknowledgements = nil
	if _, err = f.withdrawer.WithdrawAll(ctx, f.owner, reused, "withdraw-all-bound-key-6"); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("same key without the acknowledgement=%v, want an idempotency mismatch", err)
	}
}

// An acknowledgement presented on a withdrawal that creates no deadline
// obligation is refused whole: it is not a free pass, spends nothing and leaves
// the assignment in place. The same withdrawal without it then proceeds.
func TestWithdrawAllRefusesAnAcknowledgementWhereNoneIsRequired(t *testing.T) {
	t.Parallel()
	f := newDirectDeadlineFixture(t)
	ctx := t.Context()
	request := WithdrawalRequest{DeclarationID: f.later.String(), PreviewID: f.cohortPreview(t, f.owner, f.later)}
	view, err := f.withdrawer.PreviewWithdrawal(ctx, f.owner, request)
	if err != nil || len(view.UpdateDeadlines) != 0 {
		t.Fatalf("no-obligation preview=%+v err=%v", view, err)
	}
	request.SetToken = view.SetToken
	kind, reference, err := request.configuration()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := WithdrawalDeadlineFingerprint(kind, reference, request.PreviewID, request.SetToken)
	unasked := updateenforcement.Extension{EnrolmentID: f.device.String(), Version: "27.1", Before: "2026-12-20T18:00:00", After: "2027-01-10T18:00:00"}
	request.DeadlineAcknowledgements = f.acknowledgements([]updateenforcement.Extension{unasked}, fingerprint)
	var conflict *updateenforcement.Conflict
	if _, err = f.withdrawer.WithdrawAll(ctx, f.owner, request, "withdraw-all-unasked-ack-1"); !errors.As(err, &conflict) || len(conflict.Required) != 0 || conflict.MutationFingerprint != fingerprint {
		t.Fatalf("an acknowledgement where none is required=%v, want a refusal naming no obligation", err)
	}
	assertNothingWithdrawn(ctx, t, f.h, f.later)

	request.DeadlineAcknowledgements = nil
	result, err := f.withdrawer.WithdrawAll(ctx, f.owner, request, "withdraw-all-unasked-ack-2")
	if err != nil || result.Withdrawn != (WithdrawalCounts{Direct: 1}) {
		t.Fatalf("the same withdrawal without the acknowledgement=%+v err=%v", result, err)
	}
	if got := withdrawalCount(ctx, t, f.h, `SELECT count(*) FROM mdm_update_deadline_acknowledgements`); got != 0 {
		t.Fatalf("acknowledgements=%d, want none", got)
	}
}

// A cohort update-policy grant goes through the same acknowledgement.
func TestWithdrawAllWithAcknowledgementWithdrawsACohortUpdatePolicyGrant(t *testing.T) {
	t.Parallel()
	service, h, owner, _, device := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	earlier := updatePolicyDeclaration(t, h, "2026-12-01T18:00:00")
	later := updatePolicyDeclaration(t, h, "2026-12-20T18:00:00")
	workload := uuid.NewString()
	request := Request{Workloads: []Proposal{{Workload: Workload{ID: workload, Kind: UpdateWorkload, Roles: []string{"server"}}, SourceID: earlier.String()}}}
	published, err := service.Preview(ctx, owner, request)
	if err != nil || !published.Publishable {
		t.Fatalf("publication preview=%+v err=%v", published, err)
	}
	if _, err = service.Publish(ctx, owner, published.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id)VALUES($1,$2,$3)`, uuid.New(), later, device); err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	withdrawal := WithdrawalRequest{DeclarationID: earlier.String(), PreviewID: preview.ID}
	view, err := withdrawer.PreviewWithdrawal(ctx, owner, withdrawal)
	if err != nil || len(view.UpdateDeadlines) != 1 || view.UpdateDeadlines[0].EnrolmentID != device.String() || view.UpdateDeadlines[0].Before != "2026-12-01T18:00:00" || view.UpdateDeadlines[0].After != "2026-12-20T18:00:00" {
		t.Fatalf("cohort-grant preview=%+v err=%v", view, err)
	}
	withdrawal.SetToken = view.SetToken
	var challenge *updateenforcement.Conflict
	if _, err = withdrawer.WithdrawAll(ctx, owner, withdrawal, "withdraw-all-cohort-deadline-1"); !errors.As(err, &challenge) {
		t.Fatalf("challenge=%v", err)
	}
	withdrawal.DeadlineAcknowledgements = []updateenforcement.Acknowledgement{{Extension: challenge.Required[0], Reason: withdrawalAckReason, MutationFingerprint: challenge.MutationFingerprint}}
	result, err := withdrawer.WithdrawAll(ctx, owner, withdrawal, "withdraw-all-cohort-deadline-1")
	if err != nil || result.Withdrawn != (WithdrawalCounts{Cohort: 1}) || result.PublicationID == nil {
		t.Fatalf("acknowledged cohort withdrawal=%+v err=%v", result, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present`, workload); got != 0 {
		t.Fatalf("grant still present: %d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_update_deadline_acknowledgements WHERE enrolment_id=$1`, device); got != 1 {
		t.Fatalf("acknowledgements=%d, want one", got)
	}
}
