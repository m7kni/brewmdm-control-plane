package enrol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// Apple's psso.required response is macOS only. An iPhone, an iPad or a
// product no platform classifies is never challenged and never redeems, even
// when its synced assignment names a required profile; the issuer's platform
// admission decides it (#1559).
func TestADEPlatformSSOChallengesOnlyMacs(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	policy := platformSSOUnitPolicy()
	policy.Profiles = []string{platformSSOMinimumProfile, "SYNTHETIC-MINIMUM-IOS"}
	g, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, policy, "device.example.invalid", &recordingPlatformSSOAuthenticator{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 60*time.Second)
	defer cancel()
	rows := func() int {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_psso_challenges`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	bearer := []string{"Bearer " + strings.Repeat("A", platformSSOSecretLength)}
	for name, req := range map[string]platformSSORequest{
		"iPhone on a required profile":           {product: "iPhone15,2", serial: adeMinimumPhoneSerial, udid: "SYNTHETIC-UDID", capable: true},
		"iPad on a required profile":             {product: "iPad13,1", serial: adeMinimumPhoneSerial, udid: "SYNTHETIC-UDID", capable: true},
		"iPhone with a Bearer":                   {product: "iPhone15,2", serial: adeMinimumPhoneSerial, udid: "SYNTHETIC-UDID", authorization: bearer},
		"unclassified product on a Mac's serial": {product: "Unknown1,1", serial: adeMinimumMacSerial, udid: "SYNTHETIC-UDID", capable: true},
		"unclassified product with a Bearer":     {product: "Unknown1,1", serial: adeMinimumMacSerial, udid: "SYNTHETIC-UDID", authorization: bearer},
		"no product":                             {serial: adeMinimumMacSerial, udid: "SYNTHETIC-UDID", capable: true},
	} {
		outcome, err := g.decideFor(ctx, req)
		want := platformSSOAdmit
		if len(req.authorization) != 0 {
			want = platformSSORefuse
		}
		if err != nil || outcome.verdict != want || outcome.authURL != "" || outcome.admission.evaluated || outcome.admission.continuation != nil {
			t.Fatalf("%s: outcome %+v err %v, want verdict %v and no challenge", name, outcome, err, want)
		}
	}
	if n := rows(); n != 0 {
		t.Fatalf("a device that is not a Mac got %d challenges", n)
	}
	// The same serial and required profile classified as a Mac is challenged,
	// so the admissions above are the platform's alone.
	outcome, err := g.decideFor(ctx, platformSSORequest{product: "Mac14,2", serial: adeMinimumMacSerial, udid: "SYNTHETIC-UDID", capable: true})
	if err != nil || outcome.verdict != platformSSOChallenge || rows() != 1 {
		t.Fatalf("the Mac was not challenged: %+v %v", outcome, err)
	}
}

func TestADEPlatformSSOMissingConfigurationOnlyBlocksTheSelectedMac(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	g, err := NewUnavailableADEPlatformSSO(f.pool, f.prep, f.verifier,
		[]string{platformSSOMinimumProfile}, "device.example.invalid", &recordingPlatformSSOAuthenticator{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, time.Minute)
	defer cancel()
	selected := platformSSORequest{product: "Mac14,2", serial: adeMinimumMacSerial, udid: "SYNTHETIC-UDID", capable: true}
	if outcome, err := g.decideFor(ctx, selected); !errors.Is(err, errPlatformSSOUnavailable) || outcome.authURL != "" {
		t.Fatalf("selected Mac with incomplete configuration: verdict=%v err=%v", outcome.verdict, err)
	}
	for _, req := range []platformSSORequest{
		{product: "Mac14,2", serial: "UNASSIGNED-SYNTHETIC", udid: "SYNTHETIC-UDID", capable: true},
		{product: "iPhone15,2", serial: adeMinimumPhoneSerial, udid: "SYNTHETIC-UDID"},
	} {
		if outcome, err := g.decideFor(ctx, req); err != nil || outcome.verdict != platformSSOAdmit || outcome.authURL != "" {
			t.Fatalf("unselected device with incomplete configuration: verdict=%v err=%v", outcome.verdict, err)
		}
	}
}

// A continuation is spent only by the transaction that commits the issuance:
// a rolled-back issuance leaves it for the retry, and of two issuances racing
// one continuation the second waits for the first commit and then finds it
// spent (#1559).
func TestADEPlatformSSOContinuationIsSpentOnlyByACommit(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	g, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "device.example.invalid", &recordingPlatformSSOAuthenticator{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 60*time.Second)
	defer cancel()
	const udid = "SYNTHETIC-UDID"
	token := make([]byte, platformSSOLimits.SecretBytes)
	token[0] = 1
	digest := sha256.Sum256(token[:])
	if _, err := g.issue(ctx, "server", adeMinimumMacSerial, udid, platformSSOMinimumProfile); err != nil {
		t.Fatal(err)
	}
	// Stand in for the start and the authentication: the row is authenticated
	// with this continuation.
	if _, err := f.migration.Exec(ctx, `UPDATE mdm_ade_psso_challenges SET state = 'authenticated', started_at = clock_timestamp(), authenticated_at = clock_timestamp(), continuation_sha256 = $1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	continuation := platformSSOContinuation{digest: digest, policy: g.digest, serial: adeMinimumMacSerial, udid: udid}
	admission := platformSSOAdmission{evaluated: true, server: "server", profile: platformSSOMinimumProfile, continuation: &continuation}
	live := func() bool {
		t.Helper()
		ok, err := g.continuationLive(ctx, "server", platformSSOMinimumProfile, continuation)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !live() {
		t.Fatal("the authenticated continuation is not live")
	}
	// The current Settings no longer select this assignment. Even this real
	// continuation must never fall through to an ordinary ADE issue.
	otherPolicy := platformSSOUnitPolicy()
	otherPolicy.Profiles = []string{"ANOTHER-PROFILE"}
	other, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, otherPolicy, "device.example.invalid", &recordingPlatformSSOAuthenticator{})
	if err != nil {
		t.Fatal(err)
	}
	request := platformSSORequest{product: "Mac14,2", serial: adeMinimumMacSerial, udid: udid,
		authorization: []string{"Bearer " + base64.RawURLEncoding.EncodeToString(token[:])}}
	if result, err := other.decideFor(ctx, request); err != nil || result.verdict != platformSSORefuse {
		t.Fatalf("deselecting the profile accepted a stale continuation: verdict=%v err=%v", result.verdict, err)
	}
	// Checking it spends nothing.
	if !live() {
		t.Fatal("checking the continuation spent it")
	}
	first, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := admission.redeem(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := first.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !live() {
		t.Fatal("a rolled-back issuance spent the continuation")
	}
	winner, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = winner.Rollback(ctx) }()
	if err := admission.redeem(ctx, winner); err != nil {
		t.Fatal(err)
	}
	loser, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loser.Rollback(ctx) }()
	result := make(chan error, 1)
	go func() { result <- admission.redeem(ctx, loser) }()
	select {
	case err := <-result:
		t.Fatalf("the racing issuance did not wait for the first commit: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := winner.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil {
		t.Fatal("two issuances spent one continuation")
	}
	if live() {
		t.Fatal("a committed issuance left the continuation live")
	}
	// A redeemed challenge holds back nothing: the same Mac without the
	// capability or an Authorization header is admitted (recorded decision).
	outcome, err := g.decideFor(ctx, platformSSORequest{product: "Mac14,2", serial: adeMinimumMacSerial, udid: udid})
	if err != nil || outcome.verdict != platformSSOAdmit || !outcome.admission.evaluated || outcome.admission.continuation != nil {
		t.Fatalf("after redemption the Mac was not admitted: %+v %v", outcome, err)
	}
	// No continuation, nothing to redeem.
	if err := (platformSSOAdmission{evaluated: true, server: "server", profile: platformSSOMinimumProfile}).redeem(ctx, loser); err != nil {
		t.Fatalf("an admission without a continuation redeemed: %v", err)
	}
}
