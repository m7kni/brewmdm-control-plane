package ownerread

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPackageAdoptionReadsCurrentProvenanceAndMarksStaleEvidence(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	device := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Adoption Mac", "", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	service := newOwnerReadTestService(t, harness, 50)
	empty, err := service.PackageAdoption(ctx, owner, device)
	if err != nil || empty.DeviceID != device || len(empty.Items) != 0 {
		t.Fatalf("empty adoption = %#v, %v", empty, err)
	}
	seed := func(token, state string, conflict *string, taps string, confirmedAgo time.Duration) {
		t.Helper()
		id := uuid.New()
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO homebrew_package_adoption_decisions (id,device_id,kind,tap_key,token,effective_revision,observation_id,collected_at,decided_at,state,conflict,observed_versions,observed_taps)
 VALUES ($1,$2,'formula','homebrew/core',$3,4,gen_random_uuid(),clock_timestamp(),clock_timestamp(),$4,$5,'[]',$6::jsonb)`, id, device, token, state, conflict, taps); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO homebrew_package_adoption_current (device_id,kind,tap_key,token,decision_id,confirmed_observation_id,confirmed_collected_at)
 VALUES ($1,'formula','homebrew/core',$2,$3,gen_random_uuid(),clock_timestamp()-$4::interval)`, device, token, id, confirmedAgo.String()); err != nil {
			t.Fatal(err)
		}
	}
	wrongTap := "wrong-tap"
	seed("wget", "conflict", &wrongTap, `["other/tools"]`, time.Hour)
	seed("jq", "absent", nil, `[]`, 9*24*time.Hour)
	page, err := service.PackageAdoption(ctx, owner, device)
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("adoption = %#v, %v", page, err)
	}
	jq, wget := page.Items[0], page.Items[1]
	if jq.Identity != "homebrew/core/jq" || jq.State != "absent" || jq.Conflict != nil || !jq.Stale || jq.EffectiveRevision != 4 {
		t.Fatalf("stale absent item = %#v", jq)
	}
	if wget.Identity != "homebrew/core/wget" || wget.State != "conflict" || wget.Conflict == nil || *wget.Conflict != "wrong-tap" || wget.Stale ||
		len(wget.ObservedTaps) != 1 || wget.ObservedTaps[0] != "other/tools" || wget.InstallExecutionID != nil {
		t.Fatalf("conflict item = %#v", wget)
	}
	if _, err := service.PackageAdoption(ctx, owner, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing device = %v", err)
	}
	if _, err := service.PackageAdoption(ctx, owner, "not-a-device"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid device = %v", err)
	}
}
