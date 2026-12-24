package appsbooks

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/plist"
)

func TestStoreInstallWaitsForPatcherTitleRelease(t *testing.T) {
	t.Parallel()
	for _, route := range []struct {
		name, afterRelease       string
		declarative, reservation bool
	}{
		{"command", InstallQueued, false, false},
		{"declaration", InstallDeclarationAssigned, true, false},
		{"reserved-command", InstallQueued, false, true},
		{"reserved-declaration", InstallDeclarationAssigned, true, true},
	} {
		t.Run(route.name, func(t *testing.T) {
			f := newCatalogueStoreFixture(t)
			pool := f.h.ApplicationPool()
			const adam, pricing, bundle = "123456", "STDQ", "app.example.store-handover"
			const heldSerial, clearSerial = "fixture-held-serial", "fixture-clear-serial"
			held := f.seedInstallMac(t, heldSerial)
			unclaimed := f.seedInstallMac(t, clearSerial)
			group := f.seedGroup(t, "Store handover group")
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			for _, mac := range []uuid.UUID{held, unclaimed} {
				if route.declarative {
					exec(`UPDATE mdm_devices SET os_version='26.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, mac)
					f.enableDeclarativeInstall(t, mac)
				}
				exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, mac)
			}
			exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode)
 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),'required')`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
			if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
				t.Fatal(err)
			}
			at := time.Now().UTC()
			job := f.seedLedgerJob(t, "ASSOCIATE", "complete", at, adam, pricing, map[string]string{heldSerial: "succeeded", clearSerial: "succeeded"})
			for _, serial := range []string{heldSerial, clearSerial} {
				f.seedLicence(t, job, adam, pricing, serial, true, false, at)
			}
			exec(`INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
 VALUES(1,'4.1.0','{}',$1,$2,clock_timestamp())`, f.session.UserID, f.session.ID)
			exec(`INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
 VALUES(1,1,'4.1.0',$3,$1,$2,clock_timestamp())`, f.session.UserID, f.session.ID, []byte("fixture preferences"))
			seedTitle := func(bundleID, label string) func() uuid.UUID {
				t.Helper()
				item := uuid.New()
				exec(`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,$2,$3,'TESTTEAM01',$3,'CFBundleShortVersionString',$4,clock_timestamp(),'patcher',$2)`, item, label, bundleID, f.session.UserID)
				return func() uuid.UUID {
					t.Helper()
					claim := uuid.New()
					exec(`INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,state,claimed_at)
 SELECT $1,e.id,$2,d.authentication_generation,gen_random_uuid(),1,'4.1.0',$4,'update','active',clock_timestamp()
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$3`, claim, item, held, label)
					return claim
				}
			}
			releaseClaim := func(claim uuid.UUID) {
				t.Helper()
				// Inject terminal policy state only. This does not prove a device stop.
				exec(`UPDATE third_party_patcher_enrolment_title_claims
 SET state='released',released_at=clock_timestamp(),release_reason='enrolment-reset' WHERE id=$1`, claim)
			}
			claim := seedTitle(strings.ToUpper(bundle), "fixture-store-handover")()
			seedTitle("app.example.other", "fixture-other")()
			setup := &OwnerSetup{custody: &Custody{config: CustodyConfig{Pool: pool}}}
			pass := func() {
				t.Helper()
				if err := setup.reconcileUnitInstalls(f.ctx, f.uid); err != nil {
					t.Fatal(err)
				}
			}
			assertInstall := func(mac uuid.UUID, state, reason string) time.Time {
				t.Helper()
				page, err := f.service.ReadDeviceInstalls(f.ctx, f.session, mac)
				if err != nil || len(page.Installs) != 1 {
					t.Fatalf("read install outcome: %+v, %v", page, err)
				}
				row := page.Installs[0]
				if row.AdamID != adam || row.State != state || (reason == "" && row.Reason != nil) ||
					(reason != "" && (row.Reason == nil || *row.Reason != reason)) {
					gotReason := "<nil>"
					if row.Reason != nil {
						gotReason = *row.Reason
					}
					t.Fatalf("install outcome for asset %s = %s reason %q, want %s reason %q", row.AdamID, row.State, gotReason, state, reason)
				}
				return row.At
			}
			// Project only this connection's synthetic claims as reservations.
			// The shared schema still requires a real claim to start active.
			cfg := pool.Config()
			cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, `CREATE TEMP VIEW third_party_patcher_enrolment_title_claims AS
 SELECT enrolment_id,item_id,'reserved'::text AS state FROM public.third_party_patcher_enrolment_title_claims WHERE state='active'`)
				return err
			}
			reserved, err := pgxpool.NewWithConfig(f.ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(reserved.Close)
			if route.reservation {
				setup.custody.config.Pool = reserved
				pass()
				assertInstall(held, InstallBlocked, "patcher-title-held")
				assertInstall(unclaimed, route.afterRelease, "")
				setup.custody.config.Pool = pool
			}
			pass()
			assertInstall(held, InstallBlocked, "patcher-title-held")
			assertInstall(unclaimed, route.afterRelease, "")
			// An authentication rollover is not evidence that work stopped on the Mac.
			exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE serial_number=$1`, heldSerial)
			if route.declarative {
				f.capabilityReport(t, held)
			}
			exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE id=$1`, claim)
			pass()
			assertInstall(held, InstallBlocked, "patcher-title-held")
			releaseClaim(claim)
			pass()
			pass()
			assertInstall(held, route.afterRelease, "")
			wantCommands := 1
			if route.declarative {
				wantCommands = 0
			}
			if got, _ := f.queuedInstalls(t, held); got != wantCommands {
				t.Fatalf("queued InstallApplication commands = %d, want %d", got, wantCommands)
			}
			if !route.reservation {
				return
			}
			// A new hold after queueing must also stop dispatch and explain
			// the pause without erasing later device evidence.
			f.service.pool = reserved
			lateHold := seedTitle(bundle, "fixture-late-hold")
			if route.declarative {
				var channel, id string
				if err := pool.QueryRow(f.ctx, `SELECT e.device_channel_id,d.identifier FROM mdm_apps_books_installs i JOIN mdm_enrolments e ON e.id=i.enrolment_id JOIN mdm_declarations d ON d.id=i.declaration_id WHERE i.enrolment_id=$1`, held).Scan(&channel, &id); err != nil {
					t.Fatal(err)
				}
				req := declarative.Request{EnrolmentID: held, Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration/configuration/" + id}
				engine := declarativeEngine(reserved)
				if _, err := engine.Serve(f.ctx, req); err != nil {
					t.Fatalf("unheld declaration: %v", err)
				}
				lateHold()
				for _, endpoint := range []string{req.Endpoint, "declaration/activation/" + id + ".activation"} {
					req.Endpoint = endpoint
					if _, err := engine.Serve(f.ctx, req); !errors.Is(err, declarative.ErrDeclarationNotFound) {
						t.Fatalf("held declaration %s: %v", endpoint, err)
					}
				}
				assertInstall(held, InstallBlocked, "patcher-title-held")
				f.reportManagedApps(t, held, `[{"identifier":"`+bundle+`","declaration-identifier":"`+id+`","state":"managed"}]`)
				assertInstall(held, InstallManaged, "")
			} else {
				queue := command.NewPostgresQueue(reserved)
				pollInstall := func(mac uuid.UUID) string {
					t.Helper()
					reply, err := queue.ReportAndNext(f.ctx, mac, command.Result{Status: "Idle"})
					if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallApplication" {
						t.Fatalf("poll for store install: %+v, %v", reply.Command, err)
					}
					return reply.Command.UUID
				}
				pollHeld := func() {
					t.Helper()
					reply, err := queue.ReportAndNext(f.ctx, held, command.Result{Status: "Idle"})
					if err != nil || reply.Command != nil || len(reply.Body) != 0 {
						t.Fatalf("store command escaped late reservation: %+v, %v", reply.Command, err)
					}
				}
				queuedHold := lateHold()
				pollHeld()
				assertInstall(held, InstallBlocked, "patcher-title-held")
				releaseClaim(queuedHold)

				sent := pollInstall(held)
				sentAt := assertInstall(held, InstallQueued, "")
				unheldCommand := pollInstall(unclaimed)
				retryHold := lateHold()
				pollHeld()
				const retryReason = "The install command was already sent. Another send is paused while App Auto-Patch holds this title."
				if at := assertInstall(held, InstallQueued, retryReason); !at.Equal(sentAt) {
					t.Fatalf("held retry changed the send time from %v to %v", sentAt, at)
				}
				asset := Asset{AdamID: adam, PricingParam: pricing}
				page, err := f.service.ReadAssignmentDevicePage(f.ctx, f.session, f.uid, asset, uuid.Nil, &held)
				if err != nil || len(page.Devices) != 1 || page.Devices[0].EnrolmentID != held || page.Devices[0].Install == nil {
					t.Fatalf("read assignment device: %+v, %v", page, err)
				}
				if install := page.Devices[0].Install; install.State != InstallQueued || install.Reason == nil || *install.Reason != retryReason || !install.At.Equal(sentAt) {
					t.Fatalf("assignment device did not preserve the held retry: %+v", install)
				}
				if retry := pollInstall(unclaimed); retry != unheldCommand {
					t.Fatalf("unheld retry returned %q, want %q", retry, unheldCommand)
				}
				assertInstall(unclaimed, InstallQueued, "")
				releaseClaim(retryHold)
				assertInstall(held, InstallQueued, "")
				if retry := pollInstall(held); retry != sent {
					t.Fatalf("released retry returned %q, want original command %q", retry, sent)
				}

				lateHold()
				pollHeld()
				raw, err := plist.Marshal(map[string]string{"CommandUUID": sent, "Status": "Acknowledged"})
				if err != nil {
					t.Fatal(err)
				}
				if reply, err := queue.ReportAndNext(f.ctx, held, command.Result{CommandUUID: sent, Status: "Acknowledged", Raw: raw}); err != nil || reply.Command != nil {
					t.Fatalf("report late acknowledgement: %+v, %v", reply.Command, err)
				}
				assertInstall(held, InstallAcknowledged, "")
			}
		})
	}
}
