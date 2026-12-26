package checkin

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func channelHoldReader(t *testing.T, h *testdb.Harness) func(uuid.UUID) deviceread.EnrolmentDetail {
	read, _ := channelHoldReaders(t, h)
	return read
}

func channelHoldReaders(t *testing.T, h *testdb.Harness) (func(enrolment uuid.UUID) deviceread.EnrolmentDetail, func() []deviceread.EnrolmentRebindRefusal) {
	t.Helper()
	ctx := t.Context()
	user, session := uuid.New(), uuid.New()
	token, csrf := sha256.Sum256([]byte("hold-read-token-"+session.String())), sha256.Sum256([]byte("hold-read-csrf-"+session.String()))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, []any{session, user, token[:], csrf[:]}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Session{ID: session.String(), UserID: user.String(), Scope: "general"}
	readRefusals := func() []deviceread.EnrolmentRebindRefusal {
		t.Helper()
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		limits.PageItems = 1 // Force sparse scan-page continuation through real SQL.
		var result []deviceread.EnrolmentRebindRefusal
		cursor := ""
		for {
			page, err := service.RebindRefusals(ctx, principal, cursor, limits)
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, page.Refusals...)
			if page.NextCursor == nil {
				return result
			}
			if *page.NextCursor <= cursor {
				t.Fatal("refusal scan did not advance")
			}
			cursor = *page.NextCursor
		}
	}
	return func(enrolment uuid.UUID) deviceread.EnrolmentDetail {
		t.Helper()
		detail, err := service.Enrolment(ctx, auth.Session{ID: session.String(), UserID: user.String(), Scope: "general"}, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		return detail
	}, readRefusals
}

func requireChannelHold(t *testing.T, detail deviceread.EnrolmentDetail, state string, until *time.Time) {
	t.Helper()
	hold := detail.ChannelHold
	if hold == nil || hold.State != state || (until == nil) != (hold.HeldUntil == nil) || until != nil && !hold.HeldUntil.Equal(*until) {
		t.Fatalf("channel hold=%+v, want state=%s until=%v", hold, state, until)
	}
}

func identityWindowEnd(t *testing.T, h *testdb.Harness, digest []byte) time.Time {
	t.Helper()
	var at time.Time
	if err := h.MigrationPool().QueryRow(t.Context(), `SELECT issued_at + make_interval(secs => $2) FROM mdm_scep_identities WHERE certificate_sha256=$1`, digest, FirstTokenUpdateWindow.Seconds()).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at.UTC()
}

// BMC-0334: the enrolment detail reports the hold the check-in guard enforces,
// read from the same derivation, at each step of a CheckOut and re-enrolment
// driven through the production constructor over signed HTTP. Each read is
// paired with the guard's answer to a foreign lineage at that moment.
func TestEnrolmentDetailReportsTheChannelHoldTheGuardEnforces(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	read, readRefusals := channelHoldReaders(t, h)
	channel := "hold-read-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "first"), 200)
	enrolment := deviceEnrolmentID(t, h, channel)

	// Enrolled: held until CheckOut, release or retirement.
	requireChannelHold(t, read(enrolment), deviceread.ChannelHoldHeld, nil)
	refused, _ := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, refused, raceAuthenticate(channel), 400)
	refusals := readRefusals()
	if len(refusals) != 1 || refusals[0].SubjectKind != "enrolment" || refusals[0].SubjectID != enrolment.String() || refusals[0].EnrolmentID == nil || *refusals[0].EnrolmentID != enrolment.String() || refusals[0].Reason != "foreign-lineage-held-channel" || refusals[0].ChannelHold == nil || refusals[0].ChannelHold.State != "held" || refusals[0].LastRefusedAt.IsZero() {
		t.Fatalf("refused signed Authenticate projection=%+v", refusals)
	}

	// Checked out: open.
	requireSignedStatus(ctx, t, graph.transport, signedCheckOut(channel), 200)
	if current := readRefusals(); len(current) != 1 || current[0].ChannelHold == nil || current[0].ChannelHold.State != "open" {
		t.Fatalf("retained refusal must not claim a released hold: %+v", current)
	}
	if detail := read(enrolment); detail.Enrolment.State != "checked-out" {
		t.Fatalf("state=%s, want checked-out", detail.Enrolment.State)
	} else {
		requireChannelHold(t, detail, deviceread.ChannelHoldOpen, nil)
	}

	// Reinstalled profile Authenticated, no TokenUpdate yet: held until 15
	// minutes after that identity's issuance, and the guard refuses.
	reinstalled, reinstalledCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, reinstalled, raceAuthenticate(channel), 200)
	reinstalledDigest := sha256.Sum256(reinstalledCert.Raw)
	until := identityWindowEnd(t, h, reinstalledDigest[:])
	if detail := read(enrolment); detail.Enrolment.State != "disabled" {
		t.Fatalf("state=%s, want disabled", detail.Enrolment.State)
	} else {
		requireChannelHold(t, detail, deviceread.ChannelHoldAwaitingTokenUpdate, &until)
	}
	early, _ := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, early, raceAuthenticate(channel), 400)

	// The window passed: open, and the guard accepts a fresh profile.
	ageIdentityPastFirstTokenUpdateWindow(t, h, reinstalledCert)
	requireChannelHold(t, read(enrolment), deviceread.ChannelHoldOpen, nil)
	fresh, freshCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, fresh, raceAuthenticate(channel), 200)
	freshDigest := sha256.Sum256(freshCert.Raw)
	freshUntil := identityWindowEnd(t, h, freshDigest[:])
	requireChannelHold(t, read(enrolment), deviceread.ChannelHoldAwaitingTokenUpdate, &freshUntil)
	requireSignedStatus(ctx, t, fresh, raceToken(t, channel, "fresh"), 200)
	requireChannelHold(t, read(enrolment), deviceread.ChannelHoldHeld, nil)

	// A renewal successor of the enrolled lineage that Authenticates and goes
	// quiet keeps that lineage's untimed hold, however old its identity.
	successor, successorCert := issuedSuccessorTransport(t, h, graph.server, freshCert)
	requireSignedStatus(ctx, t, successor, raceAuthenticate(channel), 200)
	ageIdentityPastFirstTokenUpdateWindow(t, h, successorCert)
	ageIdentityPastFirstTokenUpdateWindow(t, h, freshCert)
	if detail := read(enrolment); detail.Enrolment.State != "disabled" {
		t.Fatalf("state=%s, want disabled", detail.Enrolment.State)
	} else {
		requireChannelHold(t, detail, deviceread.ChannelHoldHeld, nil)
	}
	late, _ := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, late, raceAuthenticate(channel), 400)
}
