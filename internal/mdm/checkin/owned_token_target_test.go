package checkin

import (
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
)

// A classified Apple TV, Apple Watch or Apple Vision completes enrolment
// through the owned TokenUpdate and then rotates its push token: the predicted
// target equals the one the validation target view derives for it. The check-in
// messages are constructed, not recorded from devices.
func TestOwnedTokenUpdateEnrolsAndRotatesOnEveryApplePlatform(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ product, platform, family, operatingSystem string }{
		{"MacBookPro18,2", "macos", "Mac", "macOS"},
		{"iPhone16,2", "ios", "iPhone", "iOS"},
		{"AppleTV14,1", "tvos", "Apple TV", "tvOS"},
		{"Watch7,1", "watchos", "Apple Watch", "watchOS"},
		{"RealityDevice14,1", "visionos", "Apple Vision", "visionOS"},
	} {
		t.Run(tc.product, func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "ProductName": tc.product, "OSVersion": "27.0"}, 200)
			requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "first"), 200)
			rotated := raceToken(t, f.channel, "first")
			rotated.PushMagic = "second"
			if err := rotated.SetTokenString("ddeeff"); err != nil {
				t.Fatal(err)
			}
			requireSignedStatus(f.ctx, t, graph.transport, rotated, 200)

			var topic, magic, token string
			var enabled bool
			var tally int
			if err := f.pool.QueryRow(f.ctx, `SELECT topic,push_magic,token_hex,enabled,token_update_tally FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&topic, &magic, &token, &enabled, &tally); err != nil || topic != "com.apple.mgmt.first" || magic != "second" || token != "ddeeff" || !enabled || tally != 2 {
				t.Fatalf("stored push = %q %q %q enabled=%t tally=%d err=%v", topic, magic, token, enabled, tally, err)
			}
			var platform, family, operatingSystem, version, channel string
			if err := f.pool.QueryRow(f.ctx, `SELECT platform,model_family,operating_system,os_version,channel FROM mdm_enrolment_validation_target WHERE normalised_id=$1`, f.channel).Scan(&platform, &family, &operatingSystem, &version, &channel); err != nil || platform != tc.platform || family != tc.family || operatingSystem != tc.operatingSystem || version != "27.0" || channel != "device" {
				t.Fatalf("target = %q %q %q %q %q err=%v", platform, family, operatingSystem, version, channel, err)
			}
		})
	}
}

// expectTokenUpdate predicts the validation target view without reading it
// back, so its copy of the view must agree for every platform the schema
// admits, and for a device with none. A platform added to the schema fails here
// until both are extended.
func TestTokenUpdateTargetExpectationMatchesTheViewOnEveryPlatform(t *testing.T) {
	t.Parallel()
	f := newOwnedCheckinGraph(t).f
	pairs := map[string][]string{"": {""}, "macos": {"Mac"}, "ios": {"iPhone", "iPad"}, "tvos": {"Apple TV"}, "watchos": {"Apple Watch"}, "visionos": {"Apple Vision"}}
	rows, err := f.h.MigrationPool().Query(f.ctx, `SELECT (regexp_matches(pg_get_constraintdef(oid),$1,'g'))[1] FROM pg_constraint WHERE conrelid='mdm_devices'::regclass AND conname='mdm_devices_platform_check'`, `'([a-z]+)'::text`)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	covered := maps.Clone(pairs)
	delete(covered, "")
	for _, platform := range admitted {
		if _, ok := pairs[platform]; !ok {
			t.Errorf("schema platform %q is not compared", platform)
		}
		delete(covered, platform)
	}
	if len(covered) != 0 {
		t.Errorf("compared platforms the schema does not admit: %v", covered)
	}
	for platform, families := range pairs {
		for _, family := range families {
			t.Run(platform+"-"+family, func(t *testing.T) {
				id, channel := uuid.New(), "expectation-"+uuid.NewString()
				if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version) VALUES($1,NULLIF($2::text,''),NULLIF($3::text,''),'27.0')`, channel, platform, family); err != nil {
					t.Fatal(err)
				}
				if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','topic','magic','aa',true,1,true)`, id, channel); err != nil {
					t.Fatal(err)
				}
				tx, err := f.pool.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				var projection []byte
				if err := tx.QueryRow(f.ctx, `SELECT to_jsonb(e) FROM mdm_enrolments e WHERE id=$1`, id).Scan(&projection); err != nil {
					t.Fatal(err)
				}
				prepared := &preparedTokenUpdate{request: raceToken(t, channel, "expectation")}
				prepared.bundle = escrowBundle{
					channel:   mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"},
					lifecycle: []byte(`{}`),
					enrolment: escrowEnrolment{present: true, id: id, projection: projection},
				}
				expected, err := expectTokenUpdate(f.ctx, tx, prepared, id, pgconv.Timestamptz(time.Now().UTC()), false, false)
				if err != nil {
					t.Fatal(err)
				}
				var same bool
				var want, got string
				if err := tx.QueryRow(f.ctx, `SELECT ($2::jsonb->'targets')=jsonb_build_array(to_jsonb(v)),to_jsonb(v)::text,($2::jsonb->'targets')::text FROM mdm_enrolment_validation_target v WHERE v.enrolment_id=$1`, id, expected.lifecycle).Scan(&same, &want, &got); err != nil || !same {
					t.Fatalf("expected targets %s, view %s, err=%v", got, want, err)
				}
			})
		}
	}
}
