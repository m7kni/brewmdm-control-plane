//go:build brewmdm_ade_fixture

// Synthetic MachineInfo comes from tools/adefixture, verified through machineinfo.NewFixtureVerifier.
// Run with -tags=http2legacy,brewmdm_ade_fixture; the gate compiles this file but does not run its tests.
package enrol

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Issue admits the device for whichever locally defined profile its synced
// readback names. Each case defines the same two macOS profiles and leaves the
// device assigned to a different one, so an Issue wired to either fixed
// profile refuses or records the wrong profile in one of them (#433 AC1).
func TestADEIssuerFixtureAdmitsTheAssignedOfTwoProfiles(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, assigned string }{
		{"second defined profile", "profile-b"},
		{"first defined profile after reassignment", "profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIssuerFixture(t)
			// The fixture defined and assigned "profile"; define the second.
			f.defineAndAssign(t, "profile-b", "Second operator profile")
			if tc.assigned == "profile" {
				if _, err := f.sync.Assign(f.ctx, "profile", []string{"SERIAL"}); err != nil {
					t.Fatal(err)
				}
				f.readback(t, "profile")
			}
			var defined int
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_ade_profiles WHERE server_id='server' AND platform='macos' AND defined_credential_version IS NOT NULL AND profile_uuid IN ('profile','profile-b')`).Scan(&defined); err != nil || defined != 2 {
				t.Fatalf("both profiles must be defined locally: %d %v", defined, err)
			}
			p, issued, err := f.issuer.Issue(f.ctx, f.claims(t, "valid.cms"))
			if err != nil {
				t.Fatalf("Issue refused the device assigned to %q: %v", tc.assigned, err)
			}
			if issued != PlatformMacOS {
				t.Fatalf("issued platform %q, want macOS", issued)
			}
			assertIssuerOutputFor(t, f, p, tc.assigned)
			// The bridge admission cites the assignment of the same profile.
			var admitted []string
			rows, err := f.h.ApplicationPool().Query(f.ctx, `SELECT a.profile_uuid FROM mdm_ade_bridge_admissions ad JOIN mdm_ade_profile_assignments a ON a.intent_id=ad.assignment_intent_id AND a.serial_number='SERIAL' AND a.server_id='server'`)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var profile string
				if err = rows.Scan(&profile); err != nil {
					t.Fatal(err)
				}
				admitted = append(admitted, profile)
			}
			if rows.Close(); rows.Err() != nil || len(admitted) != 1 || admitted[0] != tc.assigned {
				t.Fatalf("admission cites assignments %v, want exactly [%s] (%v)", admitted, tc.assigned, rows.Err())
			}
		})
	}
}

// The platform of the reserved profile is rechecked under the issue
// transaction's share lock (#433 AC2). The profile is macOS when Issue reads
// its candidate before the transaction, and becomes iOS as soon as that read
// ends, before the transaction begins. The assignment, receipt and readback
// stay the same, so only the locked recheck can refuse: without it a Mac is
// issued an iOS enrolment profile.
func TestADEIssuerFixtureRechecksProfilePlatformUnderLock(t *testing.T) {
	t.Parallel()
	f := newIssuerFixture(t)
	claims := f.claims(t, "valid.cms")
	moved := false
	f.queries.armAfter("SELECT p.profile_uuid,p.platform", func() {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_profiles SET platform='ios' WHERE server_id='server' AND profile_uuid='profile'`); err != nil {
			t.Error(err)
			return
		}
		moved = true
	})
	defer f.queries.arm("", nil)
	p, issued, err := f.issuer.Issue(f.ctx, claims)
	defer clear(p.Payload)
	defer clear(p.Signed)
	if !moved {
		t.Fatal("the pre-transaction candidate read never ran, or the platform did not move after it")
	}
	if err == nil || len(p.Payload) != 0 || len(p.Signed) != 0 {
		t.Fatalf("Issue admitted a profile whose platform moved to iOS under it: issued=%q err=%v", issued, err)
	}
	refusal, ok := obs.RefusalOf(err)
	if !ok || refusal.Step != obs.StepADEEnrolProfileSelect || refusal.Cause != obs.CauseADEEnrolProfilePlatform {
		t.Fatalf("refusal %+v (%v), want %s/%s", refusal, err, obs.StepADEEnrolProfileSelect, obs.CauseADEEnrolProfilePlatform)
	}
	assertNoIssuerRows(t, f)
}
