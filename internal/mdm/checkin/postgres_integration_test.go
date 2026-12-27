package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
)

func TestAuthenticateProductWithoutModelProjectsIOSTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	raw, err := os.ReadFile("testdata/ios-authenticate.plist")
	if err != nil {
		t.Fatal(err)
	}
	var message mdm.Authenticate
	if err := plist.Unmarshal(raw, &message); err != nil {
		t.Fatal(err)
	}
	message.Raw = raw
	service := NewPostgresService(harness.ApplicationPool(), nil)
	if err := service.AuthenticateWithCertificate(ctx, &x509.Certificate{Raw: []byte("constructed authenticated certificate")}, &message); err != nil {
		t.Fatal(err)
	}
	var system, version, identifier string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(operating_system,''),COALESCE(os_version,''),COALESCE(model_identifier,'') FROM mdm_devices WHERE device_channel_id=$1`, message.UDID).Scan(&system, &version, &identifier); err != nil {
		t.Fatal(err)
	}
	if system != "iOS" || version != "18.0" || identifier != "iPhone16,2" {
		t.Fatalf("Authenticate target=%q %q %q", system, version, identifier)
	}
	var witnessed bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_os_observations o JOIN mdm_devices d USING(device_channel_id) WHERE d.device_channel_id=$1 AND o.os_version=d.os_version AND o.authentication_generation=d.authentication_generation AND o.source_kind='authenticate' AND o.source_id=d.authentication_generation AND o.observed_at <= clock_timestamp())`, message.UDID).Scan(&witnessed); err != nil || !witnessed {
		t.Fatalf("accepted Authenticate lacks same-value/current-generation server witness: %v, %v", witnessed, err)
	}
	// An absent raw-fact tuple must not erase the richer accepted tuple.
	message.Raw = nil
	if err := service.AuthenticateWithCertificate(ctx, &x509.Certificate{Raw: []byte("constructed reauthenticated certificate")}, &message); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT operating_system,os_version,model_identifier FROM mdm_devices WHERE device_channel_id=$1`, message.UDID).Scan(&system, &version, &identifier); err != nil {
		t.Fatal(err)
	}
	if system != "iOS" || version != "18.0" || identifier != "iPhone16,2" {
		t.Fatalf("absent facts erased target=%q %q %q", system, version, identifier)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_os_observations WHERE device_channel_id=$1)`, message.UDID).Scan(&witnessed); err != nil || witnessed {
		t.Fatalf("new generation laundered retained Authenticate version: %v, %v", witnessed, err)
	}
	// The same event-local applicability rule applies to all accepted entry
	// points; lifecycle and certificate behavior is exercised, not mocked.
	for _, entry := range []string{"authenticate", "certificate"} {
		t.Run(entry, func(t *testing.T) {
			message.UDID = "tuple-" + entry
			var previousGeneration *uuid.UUID
			apply := func(fields map[string]any) {
				t.Helper()
				fields["MessageType"], fields["UDID"] = "Authenticate", message.UDID
				raw, err := plist.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				message.Raw = raw
				certificate := &x509.Certificate{Raw: []byte(uuid.NewString())}
				switch entry {
				case "authenticate":
					err = service.Authenticate(ctx, &message)
				case "certificate":
					err = service.AuthenticateWithCertificate(ctx, certificate, &message)
				}
				if err != nil {
					t.Fatal(err)
				}
				var generation *uuid.UUID
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, message.UDID).Scan(&generation); err != nil {
					t.Fatal(err)
				}
				if generation == nil || (previousGeneration != nil && *generation == *previousGeneration) {
					t.Fatal("successful Authenticate did not rotate generation")
				}
				previousGeneration = generation
				var hasWitness bool
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_os_observations WHERE device_channel_id=$1)`, message.UDID).Scan(&hasWitness); err != nil {
					t.Fatal(err)
				}
				var acceptedVersion *string
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT os_version FROM mdm_devices WHERE device_channel_id=$1`, message.UDID).Scan(&acceptedVersion); err != nil {
					t.Fatal(err)
				}
				_, supplied := fields["OSVersion"]
				if want := supplied && acceptedVersion != nil; hasWitness != want {
					t.Fatalf("Authenticate fields=%v witness=%v want=%v", fields, hasWitness, want)
				}
			}
			read := func(wantPlatform, wantFamily, wantIdentifier, wantVersion string) {
				t.Helper()
				var p, f, i, v string
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(platform,''),COALESCE(model_family,''),COALESCE(model_identifier,''),COALESCE(os_version,'') FROM mdm_devices WHERE device_channel_id=$1`, message.UDID).Scan(&p, &f, &i, &v); err != nil || p != wantPlatform || f != wantFamily || i != wantIdentifier || v != wantVersion {
					t.Errorf("Authenticate transition=%q/%q/%q/%q want=%q/%q/%q/%q err=%v", p, f, i, v, wantPlatform, wantFamily, wantIdentifier, wantVersion, err)
				}
			}
			apply(map[string]any{"ProductName": "VirtualMac2,1", "OSVersion": "26.0"})
			apply(map[string]any{"ProductName": "VirtualMac2,1"})
			read("macos", "Mac", "VirtualMac2,1", "26.0")
			apply(map[string]any{"OSVersion": "26.1"})
			read("macos", "Mac", "VirtualMac2,1", "26.1")
			apply(map[string]any{"ProductName": "iPhone16,2"})
			read("ios", "iPhone", "iPhone16,2", "")
			apply(map[string]any{"ProductName": "VirtualMac2,1", "OSVersion": "26.2"})
			apply(map[string]any{"ProductName": "iPhone16,2", "OSVersion": "not-a-version"})
			read("ios", "iPhone", "iPhone16,2", "")
			apply(map[string]any{"ProductName": "iPhone16,2", "OSVersion": "18.2"})
			read("ios", "iPhone", "iPhone16,2", "18.2")
			for _, product := range []any{"", "unrecognized", 42} {
				apply(map[string]any{"ProductName": product, "Model": "VirtualMac2,1", "OSVersion": "26.3"})
				read("", "", "iPhone16,2", "")
				// Identity-only recovery cannot adopt a previously retained version.
				apply(map[string]any{"ProductName": "iPhone16,2"})
				read("ios", "iPhone", "iPhone16,2", "")
				apply(map[string]any{"OSVersion": "18.3"})
				read("ios", "iPhone", "iPhone16,2", "18.3")
			}
			// Supplied malformed version is not omission, even for unchanged identity.
			apply(map[string]any{"OSVersion": "malformed"})
			read("ios", "iPhone", "iPhone16,2", "")
			apply(map[string]any{"ProductName": "iPhone16,2"})
			read("ios", "iPhone", "iPhone16,2", "")
			for _, tc := range [][3]string{{"AppleTV14,1", "tvos", "Apple TV"}, {"Watch7,1", "watchos", "Apple Watch"}, {"RealityDevice14,1", "visionos", "Apple Vision"}} {
				apply(map[string]any{"ProductName": tc[0], "OSVersion": "27.0"})
				read(tc[1], tc[2], tc[0], "27.0")
				// The Model fallback is a Mac fact: it never names these devices.
				apply(map[string]any{"Model": tc[0], "OSVersion": "27.0"})
				read("", "", tc[0], "")
			}
			t.Logf("tuple-safe accepted %s transitions exercised", entry)
		})
	}
}

// Observe the actual owner service transaction at the common channel barrier.
// Holding the following physical lock makes the old e,d join visibly wait on
// the wrong suffix, rather than substituting an unrelated successful race.
func TestOwnerInventoryAndApplicationUseTransactionEntryCustody(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"inventory", "application"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			files := fstest.MapFS{}
			names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range names {
				data, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
				if err != nil {
					t.Fatal(err)
				}
				files[name] = &fstest.MapFile{Data: data}
			}
			source, err := appschema.Build(files)
			if err != nil {
				t.Fatal(err)
			}
			h := testdb.StartWithSchema(t, source)
			enrolment, channel := uuid.New(), "owner-prefix-"+uuid.NewString()
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'macos','Mac','macOS','26.0')`, channel); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, enrolment, channel); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
				t.Fatal(err)
			}
			user, session := uuid.NewString(), uuid.NewString()
			if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
				t.Fatal(err)
			}
			token, csrf := sha256.Sum256([]byte("token:"+session)), sha256.Sum256([]byte("csrf:"+session))
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, session, user, token[:], csrf[:]); err != nil {
				t.Fatal(err)
			}
			testdb.SignIn(ctx, t, h.ApplicationPool(), session)
			owner := auth.Session{ID: session, UserID: user, Scope: authz.GeneralSession}
			config := h.ApplicationPool().Config()
			name := "owner-custody-" + uuid.NewString()
			config.ConnConfig.RuntimeParams["application_name"] = name
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			writer, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = writer.Rollback(ctx) }()
			if err := mdmboundary.LockDeviceChannel(ctx, writer, channel); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Exec(ctx, `SELECT device_channel_id FROM mdm_devices WHERE device_channel_id=$1 FOR UPDATE`, channel); err != nil {
				t.Fatal(err)
			}
			var writerPID int
			if err := writer.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				if kind == "inventory" {
					_, err := inventory.NewService(pool).Enqueue(ctx, owner, enrolment.String(), "DeviceInformation")
					result <- err
					return
				}
				service, err := appinstall.NewService(pool, "https://console.example.test")
				if err == nil {
					_, err = service.Create(ctx, owner, appinstall.Input{EnrolmentID: enrolment.String(), BundleIdentifier: "com.example.custody", ExpectedVersion: "1.0", Package: appinstall.Package{URL: "https://packages.example.test/constructed.pkg", SHA256: sha256.Sum256([]byte("constructed package")), Size: 1}})
				}
				result <- err
			}()
			var pid int
			var wait, query string
			awaitLockState(ctx, t, "the owner "+kind+" lock wait", []func() string{contenderReturned("owner "+kind+" bypassed the common channel barrier and", result)}, func(ctx context.Context) (bool, error) {
				err := h.AdminPool().QueryRow(ctx, `SELECT pid,wait_event,query FROM pg_stat_activity WHERE datname = current_database() AND application_name=$1 AND wait_event_type='Lock' LIMIT 1`, name).Scan(&pid, &wait, &query)
				if errors.Is(err, pgx.ErrNoRows) {
					return false, nil
				}
				return err == nil, err
			})
			t.Logf("owner %s wait_event=%s query=%s", kind, wait, query)
			if wait != "advisory" {
				t.Fatalf("owner %s waited on physical/enrolment suffix before common prefix: %s", kind, wait)
			}
			var sameBarrier bool
			if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks held JOIN pg_locks waiting ON waiting.locktype=held.locktype AND waiting.database=held.database AND waiting.classid=held.classid AND waiting.objid=held.objid AND waiting.objsubid=held.objsubid WHERE held.pid=$1 AND waiting.pid=$2 AND held.locktype='advisory' AND held.granted AND NOT waiting.granted)`, writerPID, pid).Scan(&sameBarrier); err != nil || !sameBarrier {
				t.Fatalf("owner did not wait on exact channel barrier: %v %v", sameBarrier, err)
			}
			// While the owner waits on the prefix it must not hold the enrolment
			// suffix: a competing prefix writer can still acquire that row.
			probe, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, probeErr := probe.Exec(ctx, `SELECT id FROM mdm_enrolments WHERE id=$1 FOR UPDATE NOWAIT`, enrolment)
			_ = probe.Rollback(ctx)
			if probeErr != nil {
				t.Fatalf("waiting owner held enrolment suffix: %v", probeErr)
			}
			var queued int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&queued); err != nil || queued != 0 {
				t.Fatalf("owner left effects before prefix release: %d %v", queued, err)
			}
			if err := writer.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("owner did not resume after prefix release")
			}
			var commands, deliveries int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM mdm_enterprise_application_deliveries)`).Scan(&commands, &queued, &deliveries); err != nil || commands != 1 || queued != 1 || (kind == "application" && deliveries != 1) || (kind == "inventory" && deliveries != 0) {
				t.Fatalf("permitted Mac outcome command=%d queue=%d application=%d err=%v", commands, queued, deliveries, err)
			}
			t.Logf("owner %s observed exact channel prefix, free enrolment suffix, then persisted permitted Mac delivery", kind)
		})
	}
}

// This is a documented-shape fixture, not a device recording. Exercise the
// concrete Authenticate storage and the operator inventory enqueue together.
func TestDocumentedIOSAuthenticateAllowsDeviceInformationEnqueue(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	t.Run("recorded-pair", func(t *testing.T) { exerciseRecordedIOSPair(ctx, t, h) })
	raw, err := os.ReadFile("testdata/ios-authenticate.plist")
	if err != nil {
		t.Fatal(err)
	}
	var message mdm.Authenticate
	if err := plist.Unmarshal(raw, &message); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := plist.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, exists := fields["Model"]; exists {
		t.Fatal("documented iOS vector unexpectedly supplies Model")
	}
	message.Raw = raw
	if err := NewPostgresService(h.ApplicationPool(), nil).AuthenticateWithCertificate(ctx, &x509.Certificate{Raw: []byte("constructed enqueue certificate")}, &message); err != nil {
		t.Fatal(err)
	}
	var operatingSystem string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(operating_system,'') FROM mdm_devices WHERE device_channel_id=$1`, message.UDID).Scan(&operatingSystem); err != nil {
		t.Fatal(err)
	}
	t.Logf("Authenticate operating_system=%q", operatingSystem)
	enrolmentID := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, enrolmentID, message.UDID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	user, session := uuid.NewString(), uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token:"+session)), sha256.Sum256([]byte("csrf:"+session))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, session, user, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	delivery, err := inventory.NewService(h.ApplicationPool()).Enqueue(ctx, auth.Session{ID: session, UserID: user, Scope: authz.GeneralSession}, enrolmentID.String(), "DeviceInformation")
	if err != nil {
		t.Fatalf("DeviceInformation Enqueue after documented Authenticate: %v (operating_system=%q)", err, operatingSystem)
	}
	if operatingSystem != "iOS" || delivery.RequestType != "DeviceInformation" {
		t.Fatalf("unexpected target/delivery: %q %+v", operatingSystem, delivery)
	}
	var targetOS, targetVersion, targetPlatform, targetFamily, targetEnrollment string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT operating_system,os_version,platform,model_family,enrollment FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, enrolmentID).Scan(&targetOS, &targetVersion, &targetPlatform, &targetFamily, &targetEnrollment); err != nil {
		t.Fatal(err)
	}
	if targetOS != "iOS" || targetVersion != "18.0" || targetPlatform != "ios" || targetFamily != "iPhone" || targetEnrollment != "device" {
		t.Fatalf("canonical iOS target=%s/%s/%s/%s/%s", targetOS, targetVersion, targetPlatform, targetFamily, targetEnrollment)
	}
	var requestType string
	var payload []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT c.request_type,c.raw_payload FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE q.enrolment_id=$1 AND c.command_uuid=$2 AND q.state='queued'`, enrolmentID, delivery.CommandUUID).Scan(&requestType, &payload); err != nil {
		t.Fatal(err)
	}
	var command struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Queries     []string
		}
	}
	if err := plist.Unmarshal(payload, &command); err != nil {
		t.Fatal(err)
	}
	if requestType != "DeviceInformation" || command.Command.RequestType != requestType || command.CommandUUID != delivery.CommandUUID || len(command.Command.Queries) == 0 {
		t.Fatalf("persisted command mismatch: %+v", command)
	}
	t.Log("documented no-Model iOS Authenticate -> real operator DeviceInformation queue accepted")
}
