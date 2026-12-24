package enrolmentlife

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

var inactiveNow = time.Date(2026, time.October, 29, 12, 0, 0, 0, time.UTC)

type fakeInactiveBackend struct {
	current   InactiveSettings
	rows      []InactiveCandidate
	withheld  int
	states    map[uuid.UUID]string
	evalErr   map[uuid.UUID]error
	listCalls int
	evalCalls []uuid.UUID
	updates   []InactiveSettingsUpdate
	cutoffs   []time.Time
	evalNow   []time.Time
}

func (f *fakeInactiveBackend) settings(context.Context, uuid.UUID, uuid.UUID) (InactiveSettings, error) {
	return f.current, nil
}
func (f *fakeInactiveBackend) update(_ context.Context, u InactiveSettingsUpdate) (InactiveSettings, error) {
	f.updates = append(f.updates, u)
	return InactiveSettings{ThresholdDays: u.ThresholdDays, ExcludedGroupIDs: u.ExcludedGroupIDs, Revision: u.ExpectedRevision + 1}, nil
}
func (f *fakeInactiveBackend) list(_ context.Context, _, _ uuid.UUID, cutoff time.Time, _ int) ([]InactiveCandidate, int, bool, error) {
	f.listCalls++
	f.cutoffs = append(f.cutoffs, cutoff)
	return f.rows, f.withheld, false, nil
}
func (f *fakeInactiveBackend) evaluate(_ context.Context, _, _ uuid.UUID, id uuid.UUID, now time.Time) (string, error) {
	f.evalCalls = append(f.evalCalls, id)
	f.evalNow = append(f.evalNow, now)
	if err := f.evalErr[id]; err != nil {
		return "", err
	}
	return f.states[id], nil
}

type fakeRetirer struct {
	calls []RetirementRequest
	err   map[uuid.UUID]error
}

func (f *fakeRetirer) Retire(_ context.Context, r RetirementRequest) (RetirementReceipt, error) {
	f.calls = append(f.calls, r)
	if err := f.err[r.EnrolmentID]; err != nil {
		return RetirementReceipt{}, err
	}
	return RetirementReceipt{RetirementID: uuid.New(), TargetEnrolmentID: r.EnrolmentID, RetiredByOwnerUserID: r.OwnerUserID, RetiredAt: inactiveNow, EnrolmentIDs: []uuid.UUID{r.EnrolmentID}, PublicState: "retired", IdentityDisposition: "retired-enrolment-denied", IdentityCount: 1, LineageCount: 1}, nil
}

func inactiveService(backend *fakeInactiveBackend, retirer *fakeRetirer) *InactiveRetirement {
	return newInactiveRetirement(backend, InactiveConfig{Bounds: InactiveBounds{MinimumDays: 7, MaximumDays: 365}, Retirer: retirer, PageItems: 3, Now: func() time.Time { return inactiveNow }})
}

func TestInactiveThresholdValidation(t *testing.T) {
	bounds := InactiveBounds{MinimumDays: 7, MaximumDays: 365}
	for days, want := range map[int]bool{-1: false, 0: true, 1: false, 6: false, 7: true, 30: true, 365: true, 366: false} {
		if got := bounds.ThresholdValid(days); got != want {
			t.Fatalf("ThresholdValid(%d) = %v, want %v", days, got, want)
		}
	}
	if (InactiveBounds{}).ThresholdValid(0) || (InactiveBounds{MinimumDays: 9, MaximumDays: 5}).Valid() {
		t.Fatal("unusable bounds accepted")
	}
	owner, session := uuid.New(), uuid.New()
	g1, g2 := uuid.New(), uuid.New()
	for name, update := range map[string]InactiveSettingsUpdate{
		"below minimum":   {OwnerUserID: owner, SessionID: session, ThresholdDays: 6},
		"above maximum":   {OwnerUserID: owner, SessionID: session, ThresholdDays: 366},
		"negative":        {OwnerUserID: owner, SessionID: session, ThresholdDays: -5},
		"negative rev":    {OwnerUserID: owner, SessionID: session, ThresholdDays: 30, ExpectedRevision: -1},
		"duplicate group": {OwnerUserID: owner, SessionID: session, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{g1, g1}},
		"nil group":       {OwnerUserID: owner, SessionID: session, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{uuid.Nil}},
		"too many groups": {OwnerUserID: owner, SessionID: session, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{g1, g2, uuid.New(), uuid.New()}},
	} {
		backend := &fakeInactiveBackend{}
		if _, err := inactiveService(backend, &fakeRetirer{}).SetSettings(context.Background(), update); !errors.Is(err, ErrInvalid) || len(backend.updates) != 0 {
			t.Fatalf("%s: err=%v stored=%d", name, err, len(backend.updates))
		}
	}
	backend := &fakeInactiveBackend{}
	s := inactiveService(backend, &fakeRetirer{})
	if _, err := s.SetSettings(context.Background(), InactiveSettingsUpdate{ThresholdDays: 30}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("no session: %v", err)
	}
	saved, err := s.SetSettings(context.Background(), InactiveSettingsUpdate{OwnerUserID: owner, SessionID: session, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{g2, g1}, ExpectedRevision: 4})
	if err != nil || saved.ThresholdDays != 30 || saved.Revision != 5 || len(backend.updates) != 1 {
		t.Fatalf("valid update err=%v saved=%+v", err, saved)
	}
	want := []uuid.UUID{g1, g2}
	sortIDs(want)
	if !reflect.DeepEqual(backend.updates[0].ExcludedGroupIDs, want) {
		t.Fatalf("exclusions not canonically ordered: %v", backend.updates[0].ExcludedGroupIDs)
	}
	if _, err = s.SetSettings(context.Background(), InactiveSettingsUpdate{OwnerUserID: owner, SessionID: session, ThresholdDays: 0}); err != nil {
		t.Fatalf("zero (off) rejected: %v", err)
	}
}

func TestInactiveCutoffUsesTheInjectedClock(t *testing.T) {
	cutoff, ok := InactiveCutoff(inactiveNow, 30)
	if !ok || !cutoff.Equal(time.Date(2026, time.September, 29, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("cutoff=%v ok=%v", cutoff, ok)
	}
	if _, ok = InactiveCutoff(inactiveNow, 0); ok {
		t.Fatal("threshold zero produced a cutoff")
	}
	backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}, rows: []InactiveCandidate{{EnrolmentID: uuid.New(), LastSeenAt: inactiveNow.Add(-45*24*time.Hour - time.Hour)}}, withheld: 2}
	list, err := inactiveService(backend, &fakeRetirer{}).Candidates(context.Background(), uuid.New(), uuid.New())
	if err != nil || !list.Enabled || list.Cutoff == nil || !list.Cutoff.Equal(cutoff) || !backend.cutoffs[0].Equal(cutoff) || !list.EvaluatedAt.Equal(inactiveNow) {
		t.Fatalf("list=%+v err=%v", list, err)
	}
	if list.Candidates[0].InactiveDays != 45 || list.WithheldUnprovenMembership != 2 {
		t.Fatalf("days/withheld wrong: %+v", list)
	}
}

func TestInactiveDefaultOffDoesNothing(t *testing.T) {
	id := uuid.New()
	backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 0}, rows: []InactiveCandidate{{EnrolmentID: id}}, states: map[uuid.UUID]string{id: inactiveCandidate}}
	retirer := &fakeRetirer{}
	s := inactiveService(backend, retirer)
	list, err := s.Candidates(context.Background(), uuid.New(), uuid.New())
	if err != nil || list.Enabled || list.Cutoff != nil || len(list.Candidates) != 0 || backend.listCalls != 0 {
		t.Fatalf("off list=%+v err=%v listCalls=%d", list, err, backend.listCalls)
	}
	_, err = s.Apply(context.Background(), InactiveApplyRequest{OwnerUserID: uuid.New(), SessionID: uuid.New(), Key: "0123456789abcdef", EnrolmentIDs: []uuid.UUID{id}})
	if !errors.Is(err, ErrConflict) || len(retirer.calls) != 0 || len(backend.evalCalls) != 0 {
		t.Fatalf("off apply err=%v retire=%d eval=%d", err, len(retirer.calls), len(backend.evalCalls))
	}
}

func TestInactiveApplyRetiresEligibleOnceAndReportsEverySkip(t *testing.T) {
	owner, session := uuid.New(), uuid.New()
	ids := map[string]uuid.UUID{}
	states := map[uuid.UUID]string{}
	for name, state := range map[string]string{"inactive": inactiveCandidate, "active": inactiveActive, "excluded": inactiveExcluded, "retired": inactiveRetired, "unproven": inactiveUnproven, "missing": inactiveIneligible} {
		ids[name] = uuid.New()
		states[ids[name]] = state
	}
	backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}, states: states}
	retirer := &fakeRetirer{}
	s := newInactiveRetirement(backend, InactiveConfig{Bounds: InactiveBounds{MinimumDays: 7, MaximumDays: 365}, Retirer: retirer, PageItems: 10, Now: func() time.Time { return inactiveNow }})
	var request []uuid.UUID
	for _, id := range ids {
		request = append(request, id)
	}
	result, err := s.Apply(context.Background(), InactiveApplyRequest{OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: request})
	if err != nil || len(result.Outcomes) != len(ids) {
		t.Fatalf("apply err=%v result=%+v", err, result)
	}
	if len(retirer.calls) != 1 || retirer.calls[0].EnrolmentID != ids["inactive"] || retirer.calls[0].OwnerUserID != owner || retirer.calls[0].SessionID != session {
		t.Fatalf("retirement service calls = %+v", retirer.calls)
	}
	wantDigest, wantFingerprint := Digests(inactiveItemKey(owner, "0123456789abcdef", ids["inactive"]), &[]uuid.UUID{ids["inactive"]}[0])
	if retirer.calls[0].IdempotencyDigest != wantDigest || retirer.calls[0].RequestFingerprint != wantFingerprint {
		t.Fatal("retirement did not use the per-enrolment derived idempotency digests")
	}
	byID := map[uuid.UUID]InactiveApplyOutcome{}
	for _, o := range result.Outcomes {
		byID[o.EnrolmentID] = o
	}
	if o := byID[ids["inactive"]]; o.Outcome != "retired" || o.Receipt == nil || o.Receipt.TargetEnrolmentID != ids["inactive"] {
		t.Fatalf("inactive outcome %+v", o)
	}
	for name, reason := range map[string]string{"active": "checked-in-since", "excluded": "excluded", "retired": "already-retired", "unproven": "membership-unproven", "missing": "ineligible"} {
		if o := byID[ids[name]]; o.Outcome != "skipped" || o.Reason != reason || o.Receipt != nil {
			t.Fatalf("%s outcome %+v", name, o)
		}
	}
}

func TestInactiveApplyDerivedKeysAreStablePerKeyAndEnrolment(t *testing.T) {
	owner, a, b := uuid.New(), uuid.New(), uuid.New()
	first, second := inactiveItemKey(owner, "0123456789abcdef", a), inactiveItemKey(owner, "0123456789abcdef", a)
	if first != second {
		t.Fatal("derived key is not deterministic")
	}
	for name, other := range map[string]string{"enrolment": inactiveItemKey(owner, "0123456789abcdef", b), "key": inactiveItemKey(owner, "0123456789abcdeg", a), "owner": inactiveItemKey(uuid.New(), "0123456789abcdef", a)} {
		if other == first {
			t.Fatalf("derived key ignores %s", name)
		}
	}
}

func TestInactiveApplyStopsOnForbiddenAndHaltsOnUnavailable(t *testing.T) {
	owner, session := uuid.New(), uuid.New()
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	all := []uuid.UUID{a, b, c}
	sortIDs(all)
	first, second, third := all[0], all[1], all[2]
	backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}, states: map[uuid.UUID]string{first: inactiveCandidate, second: inactiveCandidate, third: inactiveCandidate}}
	retirer := &fakeRetirer{err: map[uuid.UUID]error{first: ErrConflict, second: ErrUnavailable}}
	s := newInactiveRetirement(backend, InactiveConfig{Bounds: InactiveBounds{MinimumDays: 7, MaximumDays: 365}, Retirer: retirer, PageItems: 10, Now: func() time.Time { return inactiveNow }})
	result, err := s.Apply(context.Background(), InactiveApplyRequest{OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: all})
	if err != nil || len(result.Outcomes) != 3 || len(retirer.calls) != 2 {
		t.Fatalf("err=%v outcomes=%+v calls=%d", err, result.Outcomes, len(retirer.calls))
	}
	if result.Outcomes[0].Outcome != "skipped" || result.Outcomes[0].Reason != "retirement-refused" || result.Outcomes[1].Outcome != "not-attempted" || result.Outcomes[2].Outcome != "not-attempted" {
		t.Fatalf("outcomes %+v", result.Outcomes)
	}
	if len(backend.evalCalls) != 2 || result.Halted != "unavailable" {
		t.Fatalf("evaluated %d after halt, halted=%q", len(backend.evalCalls), result.Halted)
	}
	for _, now := range backend.evalNow {
		if !now.Equal(inactiveNow) {
			t.Fatalf("evaluate was not handed the injected clock: %v", now)
		}
	}
	retirer = &fakeRetirer{err: map[uuid.UUID]error{first: ErrForbidden}}
	s = newInactiveRetirement(backend, InactiveConfig{Bounds: InactiveBounds{MinimumDays: 7, MaximumDays: 365}, Retirer: retirer, PageItems: 10, Now: func() time.Time { return inactiveNow }})
	if _, err = s.Apply(context.Background(), InactiveApplyRequest{OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: all}); !errors.Is(err, ErrForbidden) || len(retirer.calls) != 1 {
		t.Fatalf("forbidden err=%v calls=%d", err, len(retirer.calls))
	}
}

func TestInactiveApplyRefusesMalformedConfirmationsBeforeAnyEffect(t *testing.T) {
	owner, session, id := uuid.New(), uuid.New(), uuid.New()
	for name, request := range map[string]InactiveApplyRequest{
		"short key":    {OwnerUserID: owner, SessionID: session, Key: "short", EnrolmentIDs: []uuid.UUID{id}},
		"long key":     {OwnerUserID: owner, SessionID: session, Key: string(make([]byte, 129)), EnrolmentIDs: []uuid.UUID{id}},
		"empty":        {OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef"},
		"duplicates":   {OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: []uuid.UUID{id, id}},
		"nil id":       {OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: []uuid.UUID{uuid.Nil}},
		"over the cap": {OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New()}},
	} {
		backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}}
		retirer := &fakeRetirer{}
		if _, err := inactiveService(backend, retirer).Apply(context.Background(), request); !errors.Is(err, ErrInvalid) || len(retirer.calls) != 0 || len(backend.evalCalls) != 0 {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
	if _, err := inactiveService(&fakeInactiveBackend{}, &fakeRetirer{}).Apply(context.Background(), InactiveApplyRequest{Key: "0123456789abcdef", EnrolmentIDs: []uuid.UUID{id}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("no session: %v", err)
	}
}

func TestInactiveApplyReportsCommittedRetirementsWhenAuthorityIsLostMidLoop(t *testing.T) {
	owner, session := uuid.New(), uuid.New()
	all := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	sortIDs(all)
	backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}, states: map[uuid.UUID]string{all[0]: inactiveCandidate, all[1]: inactiveCandidate, all[2]: inactiveCandidate}}
	retirer := &fakeRetirer{err: map[uuid.UUID]error{all[1]: ErrForbidden}}
	result, err := inactiveService(backend, retirer).Apply(context.Background(), InactiveApplyRequest{OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: all})
	if err != nil || result.Halted != "forbidden" || len(result.Outcomes) != 3 || len(retirer.calls) != 2 {
		t.Fatalf("err=%v result=%+v calls=%d", err, result, len(retirer.calls))
	}
	if result.Outcomes[0].Outcome != "retired" || result.Outcomes[0].Receipt == nil || result.Outcomes[1].Outcome != "not-attempted" || result.Outcomes[2].Outcome != "not-attempted" || result.Outcomes[2].Reason != "forbidden" {
		t.Fatalf("outcomes %+v", result.Outcomes)
	}
	// Authority lost in evaluate, after one retirement, reports the same way.
	backend = &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}, states: map[uuid.UUID]string{all[0]: inactiveCandidate}, evalErr: map[uuid.UUID]error{all[1]: ErrForbidden}}
	retirer = &fakeRetirer{}
	result, err = inactiveService(backend, retirer).Apply(context.Background(), InactiveApplyRequest{OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: all})
	if err != nil || result.Halted != "forbidden" || len(retirer.calls) != 1 || result.Outcomes[0].Outcome != "retired" {
		t.Fatalf("evaluate forbidden: err=%v result=%+v", err, result)
	}
}

func TestInactiveApplyTreatsAThresholdTurnedOffMidConfirmationAsSkipped(t *testing.T) {
	id := uuid.New()
	backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}, states: map[uuid.UUID]string{id: inactiveThresholdOff}}
	retirer := &fakeRetirer{}
	result, err := inactiveService(backend, retirer).Apply(context.Background(), InactiveApplyRequest{OwnerUserID: uuid.New(), SessionID: uuid.New(), Key: "0123456789abcdef", EnrolmentIDs: []uuid.UUID{id}})
	if err != nil || len(retirer.calls) != 0 || result.Outcomes[0].Reason != "threshold-off" {
		t.Fatalf("err=%v result=%+v calls=%d", err, result, len(retirer.calls))
	}
}

func TestInactiveApplyHandsRetireAnAtomicGuardAndReportsItsRefusal(t *testing.T) {
	owner, session := uuid.New(), uuid.New()
	all := []uuid.UUID{uuid.New(), uuid.New()}
	sortIDs(all)
	backend := &fakeInactiveBackend{current: InactiveSettings{ThresholdDays: 30}, states: map[uuid.UUID]string{all[0]: inactiveCandidate, all[1]: inactiveCandidate}}
	// The first device passes the early check and then connects before Retire
	// takes its lock: Retire answers with the guard's refusal, not a retirement.
	retirer := &fakeRetirer{err: map[uuid.UUID]error{all[0]: &InactivityRefusal{State: inactiveActive}}}
	result, err := inactiveService(backend, retirer).Apply(context.Background(), InactiveApplyRequest{OwnerUserID: owner, SessionID: session, Key: "0123456789abcdef", EnrolmentIDs: all})
	if err != nil || result.Halted != "" || len(result.Outcomes) != 2 || len(retirer.calls) != 2 {
		t.Fatalf("err=%v result=%+v calls=%d", err, result, len(retirer.calls))
	}
	if o := result.Outcomes[0]; o.Outcome != "skipped" || o.Reason != "checked-in-since" || o.Receipt != nil {
		t.Fatalf("refused outcome %+v", o)
	}
	if o := result.Outcomes[1]; o.Outcome != "retired" {
		t.Fatalf("next device was not retired: %+v", o)
	}
	for _, call := range retirer.calls {
		if call.Guard == nil || !call.Guard.Now.Equal(inactiveNow) {
			t.Fatalf("Retire was not handed the guard at the confirmation instant: %+v", call.Guard)
		}
	}
	if !errors.Is(&InactivityRefusal{State: inactiveExcluded}, ErrConflict) {
		t.Fatal("a guard refusal must also be a conflict")
	}
}

func TestInactiveRetirementIsComposedOnlyWithAnAuditAppender(t *testing.T) {
	bounds := InactiveBounds{MinimumDays: 7, MaximumDays: 365}
	pool := new(pgxpool.Pool) // never used: construction only
	if _, err := NewInactiveRetirement(InactiveConfig{Pool: pool, Bounds: bounds, Retirer: &fakeRetirer{}, PageItems: 10}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a retirer with no appender and no explicit one was accepted: %v", err)
	}
	if _, err := NewInactiveRetirement(InactiveConfig{Pool: pool, Bounds: bounds, Retirer: &fakeRetirer{}, Audit: audit.NewPostgresAppender(), PageItems: 10}); err != nil {
		t.Fatalf("explicit appender: %v", err)
	}
	// The lifecycle Service already holds the appender, so composing over it
	// needs nothing more.
	if _, err := NewInactiveRetirement(InactiveConfig{Pool: pool, Bounds: bounds, Retirer: &Service{config: Config{Audit: audit.NewPostgresAppender()}}, PageItems: 10}); err != nil {
		t.Fatalf("lifecycle service appender: %v", err)
	}
	if _, err := NewInactiveRetirement(InactiveConfig{Pool: pool, Bounds: bounds, Retirer: &Service{}, PageItems: 10}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a lifecycle service without an appender was accepted: %v", err)
	}
}
