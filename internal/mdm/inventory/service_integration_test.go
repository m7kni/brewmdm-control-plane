package inventory

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestInventoryEnqueueUsesPersistedPlatformQueries(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fragments := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		raw, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		fragments[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(fragments)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	user, sid := uuid.NewString(), uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token:"+sid)), sha256.Sum256([]byte("csrf:"+sid))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sid, user, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), sid)
	session := auth.Session{ID: sid, UserID: user, Scope: authz.GeneralSession}
	for _, tc := range []struct {
		name, platform, family, os, version string
		rights                              int64
	}{
		{"iphone", "ios", "iPhone", "iOS", "26.0", 8191}, {"ipad", "ios", "iPad", "iOS", "26.0", 8191}, {"mac", "macos", "Mac", "macOS", "26.0", 8191}, {"old-iphone", "ios", "iPhone", "iOS", "11.0", 8191}, {"unknown", "", "", "iOS", "26.0", 8191}, {"device-info-only", "ios", "iPhone", "iOS", "26.0", 16},
		{"missing-device-info-right", "ios", "iPhone", "iOS", "26.0", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.New()
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,NULLIF($2,''),NULLIF($3,''),$4,$5)`, tc.name, tc.platform, tc.family, tc.os, tc.version); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, id, tc.name); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, tc.rights); err != nil {
				t.Fatal(err)
			}
			if tc.name == "missing-device-info-right" {
				if _, err := NewService(h.ApplicationPool()).Enqueue(ctx, session, id.String(), "RefreshInventory"); !errors.Is(err, ErrForbidden) {
					t.Fatalf("refresh without the issued device information right: %v", err)
				}
				return
			}
			d, err := NewService(h.ApplicationPool()).Enqueue(ctx, session, id.String(), "DeviceInformation")
			if tc.platform == "" {
				if err == nil {
					t.Error("unknown platform accepted query command")
				}
				if _, err := NewService(h.ApplicationPool()).Enqueue(ctx, session, id.String(), "RefreshInventory"); !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("refresh accepted unknown platform: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var personal bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT requested_by_user_id=$2 AND request_authority=$3 FROM mdm_commands WHERE command_uuid=$1`, d.CommandUUID, session.UserID, authz.OperationsCreate).Scan(&personal); err != nil || !personal {
				t.Fatalf("inventory requester = %t, %v", personal, err)
			}
			var raw []byte
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1`, d.CommandUUID).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var wire struct {
				CommandUUID string
				Command     struct {
					RequestType string
					Queries     []string
				}
			}
			if err := plist.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if wire.CommandUUID != d.CommandUUID || wire.Command.RequestType != "DeviceInformation" {
				t.Fatalf("wrong queued envelope: %+v", wire)
			}
			qs := wire.Command.Queries
			if tc.platform == "ios" {
				for _, key := range []string{"IsActivationLockEnabled", "IsMultiUser", "IsNetworkTethered", "DataRoamingEnabled", "PersonalHotspotEnabled"} {
					if tc.rights == 16 && (key == "IsNetworkTethered" || key == "DataRoamingEnabled" || key == "PersonalHotspotEnabled") {
						if slices.Contains(qs, key) {
							t.Errorf("network query without issued network right: %s", key)
						}
						continue
					}
					if !slices.Contains(qs, key) {
						t.Errorf("missing iOS query %s: %v", key, qs)
					}
				}
				if slices.Contains(qs, "IsAppleSilicon") {
					t.Errorf("Mac query leaked to iOS: %v", qs)
				}
				if slices.Contains(qs, "ServiceSubscriptions") != (tc.version != "11.0" && tc.rights != 16) {
					t.Errorf("subscriptions support floor ignored: %v", qs)
				}
			} else {
				if !slices.Contains(qs, "IsAppleSilicon") || slices.Contains(qs, "ServiceSubscriptions") || slices.Contains(qs, "IsNetworkTethered") {
					t.Errorf("wrong Mac query set: %v", qs)
				}
			}
			target := mdmschema.Target{Platform: tc.platform, ModelFamily: tc.family, OS: tc.os, OSVersion: tc.version, Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true, Supervised: true}
			for _, q := range qs {
				if err := mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", "Queries.QueriesItem."+q, target); err != nil {
					t.Errorf("unsupported query %s: %v", q, err)
				}
			}
			if tc.name != "mac" && tc.name != "device-info-only" {
				return
			}
			pool := h.ApplicationPool()
			service := NewService(pool)
			if _, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='in_flight',sent_at=clock_timestamp(),attempts=1 WHERE enrolment_id=$1`, id); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, id); err != nil {
				t.Fatal(err)
			}
			if _, err := service.Enqueue(ctx, auth.Session{}, id.String(), "RefreshInventory"); !errors.Is(err, ErrForbidden) {
				t.Fatalf("refresh without operator authority: %v", err)
			}
			for range 2 {
				receipt, err := service.Enqueue(ctx, session, id.String(), "RefreshInventory")
				if err != nil || receipt.CommandUUID != d.CommandUUID {
					t.Fatalf("refresh did not reuse in-flight DeviceInformation: %+v, %v", receipt, err)
				}
			}
			var commands []string
			var wake bool
			if err := pool.QueryRow(ctx, `SELECT array_agg(c.request_type ORDER BY c.request_type),
 EXISTS(SELECT 1 FROM mdm_push_dispatch WHERE enrolment_id=$1)
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1`, id).Scan(&commands, &wake); err != nil {
				t.Fatal(err)
			}
			want := []string{"DeviceInformation"}
			if tc.name == "mac" {
				want = []string{"CertificateList", "DeviceInformation", "InstalledApplicationList", "ProfileList", "SecurityInfo", "UserList"}
			}
			if !slices.Equal(commands, want) || wake != (tc.name == "mac") {
				t.Fatalf("refresh queued %v (push scheduled: %t), want %v", commands, wake, want)
			}
			if tc.name == "mac" {
				t.Run("expired-refresh", func(t *testing.T) {
					checkRefreshReplacesExpiredQuery(ctx, t, h, session, id, d.CommandUUID)
				})
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
			if _, err := service.Enqueue(ctx, session, id.String(), "RefreshInventory"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("refresh accepted a disabled enrolment: %v", err)
			}
		})
	}
}

func checkRefreshReplacesExpiredQuery(ctx context.Context, t *testing.T, h *testdb.Harness, session auth.Session, id uuid.UUID, expiredUUID string) {
	t.Helper()
	pool := h.ApplicationPool()
	service := NewService(pool)
	// Age the sent DeviceInformation, but leave its queue row unswept and the
	// other five real refresh queries live. Start with no pending wake.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 second' WHERE command_uuid=$1`, expiredUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	type queueEntry struct {
		ID                       uuid.UUID
		CommandUUID, Type, State string
		ExpiresAt                time.Time
		Live                     bool
	}
	snapshot := func() []queueEntry {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT q.id,c.command_uuid,c.request_type,q.state,c.expires_at,c.expires_at>clock_timestamp()
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 ORDER BY q.queue_position`, id)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[queueEntry])
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
	before := snapshot()
	if len(before) != 6 || before[0].CommandUUID != expiredUUID || before[0].State != "in_flight" || before[0].Live {
		t.Fatalf("expected an unswept expired DeviceInformation and five other queries: %+v", before)
	}
	for _, query := range before[1:] {
		if query.State != "queued" || !query.Live {
			t.Fatalf("expected an unchanged live query before refresh: %+v", query)
		}
	}
	var replacement Delivery
	for attempt := range 2 {
		receipt, err := service.Enqueue(ctx, session, id.String(), "RefreshInventory")
		if err != nil {
			t.Fatal(err)
		}
		if receipt.CommandUUID == expiredUUID {
			t.Fatalf("refresh reused expired DeviceInformation: %+v", receipt)
		}
		if attempt == 0 {
			replacement = receipt
		} else if receipt != replacement {
			t.Fatalf("repeat refresh did not reuse the replacement: got %+v, want %+v", receipt, replacement)
		}
		after := snapshot()
		if len(after) != len(before)+1 || !slices.Equal(after[:len(before)], before) {
			t.Fatalf("refresh must preserve every existing row and append one replacement: before %+v, after %+v", before, after)
		}
		added := after[len(before)]
		if !added.Live || added.State != "queued" || added.Type != "DeviceInformation" || receipt.RequestType != added.Type || receipt.CommandUUID != added.CommandUUID || !receipt.ExpiresAt.Equal(added.ExpiresAt) {
			t.Fatalf("receipt %+v does not identify a queued live DeviceInformation replacement: %+v", receipt, added)
		}
		var generation int64
		if err := pool.QueryRow(ctx, `SELECT generation FROM mdm_push_dispatch WHERE enrolment_id=$1`, id).Scan(&generation); err != nil || generation != 1 {
			t.Fatalf("replacement should schedule one wake and a repeat refresh none: generation %d, %v", generation, err)
		}
	}
}
