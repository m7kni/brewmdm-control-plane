package enrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestADEDevicePlatformFollowsSignedProduct(t *testing.T) {
	for product, want := range map[string]Platform{"MacBookPro18,3": PlatformMacOS, "Mac14,2": PlatformMacOS, "VirtualMac2,1": PlatformMacOS, "iPhone15,2": PlatformIOS, "iPad13,1": PlatformIOS} {
		if got, ok := adeDevicePlatform(product); !ok || got != want {
			t.Fatalf("adeDevicePlatform(%q) = %q, %v; want %q", product, got, ok, want)
		}
	}
	for _, product := range []string{"", "product", "AppleTV11,1", "MacBookPro", "iphone15,2", "iPhone15,2 "} {
		if got, ok := adeDevicePlatform(product); ok {
			t.Fatalf("adeDevicePlatform(%q) admitted as %q", product, got)
		}
	}
}

// One instance, one ADE server, an iOS and a macOS profile, each assigned to
// its own device. Admission follows each device's synced readback; an
// undefined, foreign-server or platform-mismatched profile is refused.
func TestADEAdmissionFollowsEachDevicesLocallyDefinedProfile(t *testing.T) {
	t.Parallel()
	const (
		iosProfile     = "EE31F97D-SYNTHETIC-IOS"
		macProfile     = "98444E8A-SYNTHETIC-MACOS"
		undefined      = "UNDEFINED-SYNTHETIC"
		fetchedProfile = "FETCHED-SYNTHETIC"
		foreignProfile = "FOREIGN-SYNTHETIC"
	)
	readbacks := map[string]string{
		"IPHONESERIAL": iosProfile, "MACSERIAL": macProfile, "UNDEFSERIAL": undefined,
		"FETCHEDSERIAL": fetchedProfile, "FOREIGNSERIAL": foreignProfile,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	cfg := h.ApplicationPool().Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var instance string
	if err = pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("synthetic ADE profile selection wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: key[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := ade.NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(pool, prep)
	if err != nil {
		t.Fatal(err)
	}
	clientConfig := ade.ClientConfig{UserAgent: "BrewMDM ADE profile selection component", Transport: identityWire(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" {
			t.Fatal("fixture egress refused")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic-session"}`
		case "/account":
			body = `{"server_uuid":"server","server_name":"fixture","admin_id":"fixture"}`
		case "/profile/devices":
			var request struct {
				Profile string   `json:"profile_uuid"`
				Devices []string `json:"devices"`
			}
			if e := json.NewDecoder(r.Body).Decode(&request); e != nil || len(request.Devices) != 1 {
				t.Fatalf("unexpected assignment request %v", e)
			}
			raw, e := json.Marshal(map[string]any{"profile_uuid": request.Profile, "devices": map[string]string{request.Devices[0]: "SUCCESS"}})
			if e != nil {
				t.Fatal(e)
			}
			body = string(raw)
		default:
			t.Fatalf("unexpected fixture request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(ctx, token, "", clientConfig); err != nil {
		t.Fatal(err)
	}
	coordinates, err := custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ade.NewClient(clientConfig, custody)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.BindCredential(ctx, coordinates); err != nil {
		t.Fatal(err)
	}
	store, err := adesync.NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	binding := adesync.Binding{ServerID: "server", CredentialVersion: coordinates.Version}
	readback := func(cursor string) {
		tx, e := store.BeginSync(ctx, binding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(ctx)
		if e = tx.Reset(ctx); e != nil {
			t.Fatal(e)
		}
		devices := make([]ade.Device, 0, len(readbacks))
		for serial, profile := range readbacks {
			p, s := profile, ade.ProfileStatus("assigned")
			devices = append(devices, ade.Device{SerialNumber: serial, ProfileUUID: &p, ProfileStatus: &s})
		}
		if e = tx.Apply(ctx, devices, time.Now()); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx, adesync.Cursor{Value: cursor, ObservedAt: time.Now()}); e != nil {
			t.Fatal(e)
		}
	}
	readback("profile-selection-baseline")
	for profile, platform := range map[string]string{iosProfile: "ios", macProfile: "macos"} {
		if err = store.PutDefinedProfile(ctx, binding, profile, adesync.Target{Platform: platform, Major: 27}, ade.ProfileDefinition{ProfileName: "Synthetic " + platform}); err != nil {
			t.Fatal(err)
		}
	}
	// Provider readback and a stored profile do not prove a local Define success.
	if err = store.PutProfile(ctx, binding, fetchedProfile, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Synthetic fetched profile"}); err != nil {
		t.Fatal(err)
	}
	// The foreign profile is defined, but for another ADE server only.
	if _, err = h.MigrationPool().Exec(ctx, `INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES('other-server','other-version');
	 INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version) VALUES('other-server','`+foreignProfile+`','macos',27,0,'{}','other-version')`); err != nil {
		t.Fatal(err)
	}
	sync, err := adesync.New(client, store, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	for _, assignment := range [][2]string{{iosProfile, "IPHONESERIAL"}, {macProfile, "MACSERIAL"}} {
		if _, err = sync.Assign(ctx, assignment[0], []string{assignment[1]}); err != nil {
			t.Fatal(err)
		}
	}
	readback("profile-selection-readback")
	prepared, err := prep.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	server := prepared.Facts().ServerID
	if server != "server" {
		t.Fatalf("prepared server %q", server)
	}
	// The assignment predicate the bridge core re-proves under its fence.
	assigned := func(serial, profile string) bool {
		tx, e := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		_, e = adesync.ReadBridgeAssignment(ctx, tx, adesync.Binding{ServerID: server, CredentialVersion: prepared.Facts().Version}, serial, profile)
		if e != nil && !errors.Is(e, adesync.ErrBridgeAssignmentUnproven) {
			t.Fatal(e)
		}
		return e == nil
	}
	for _, admitted := range []struct{ serial, product, profile, other string }{
		{"IPHONESERIAL", "iPhone15,2", iosProfile, macProfile},
		{"MACSERIAL", "MacBookPro18,3", macProfile, iosProfile},
	} {
		device, ok := adeDevicePlatform(admitted.product)
		if !ok {
			t.Fatalf("%s product unclassified", admitted.serial)
		}
		got, e := assignedADEProfile(ctx, pool, server, admitted.serial, device)
		if e != nil || got != admitted.profile {
			t.Fatalf("%s admitted profile %q, %v; want %q", admitted.serial, got, e, admitted.profile)
		}
		if !assigned(admitted.serial, got) {
			t.Fatalf("%s readback/receipt predicate refused its own profile %q", admitted.serial, got)
		}
		// One configured profile could admit only one of these devices.
		if assigned(admitted.serial, admitted.other) {
			t.Fatalf("%s admitted under the other platform's profile", admitted.serial)
		}
	}
	for _, refused := range []struct {
		name, server, serial, product string
		cause                         obs.Cause
	}{
		{"undefined profile", server, "UNDEFSERIAL", "MacBookPro18,3", obs.CauseADEEnrolDeviceNotAssigned},
		{"fetched profile without local definition", server, "FETCHEDSERIAL", "MacBookPro18,3", obs.CauseADEEnrolDeviceNotAssigned},
		{"foreign-server profile", server, "FOREIGNSERIAL", "MacBookPro18,3", obs.CauseADEEnrolDeviceNotAssigned},
		{"foreign server", "other-server", "FOREIGNSERIAL", "MacBookPro18,3", obs.CauseADEEnrolDeviceNotAssigned},
		{"macOS device on iOS profile", server, "IPHONESERIAL", "MacBookPro18,3", obs.CauseADEEnrolAssignmentPlatform},
		{"iOS device on macOS profile", server, "MACSERIAL", "iPhone15,2", obs.CauseADEEnrolAssignmentPlatform},
		{"unknown serial", server, "ABSENTSERIAL", "MacBookPro18,3", obs.CauseADEEnrolDeviceNotAssigned},
	} {
		device, ok := adeDevicePlatform(refused.product)
		if !ok {
			t.Fatalf("%s: product unclassified", refused.name)
		}
		got, e := assignedADEProfile(ctx, pool, refused.server, refused.serial, device)
		if !errors.Is(e, ErrIdentityRefused) || got != "" {
			t.Fatalf("%s: admitted %q, %v", refused.name, got, e)
		}
		// The refusal names its cause: a device with no synced assignment is not
		// the same fault as a profile on the wrong platform.
		want := obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolAssignmentRead, Cause: refused.cause}
		if refusal, named := obs.RefusalOf(e); !named || refusal != want {
			t.Fatalf("%s: refusal %+v (named=%t), want %+v", refused.name, refusal, named, want)
		}
	}
}
