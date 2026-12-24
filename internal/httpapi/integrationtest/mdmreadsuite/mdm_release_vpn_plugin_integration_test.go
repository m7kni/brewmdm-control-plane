package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Combines the certificate variant and Mac composed identifier from Apple's
// VPN plug-in examples at the 27.3 release pin (4247d8083a5d). All endpoints in
// the payload are inert. The fixture neither issues an identity nor connects
// a tunnel; it observes only a synthetic management.declarations report.
func TestMDMReleaseVPNPluginMountedLifecycle(t *testing.T) {
	t.Parallel()
	const (
		vpnType           = "com.apple.configuration.network.vpn.vpn-plugin"
		assetType         = "com.apple.asset.credential.acme"
		identifier        = "com.example.release-vpn"
		assetIdentifier   = identifier + ".identity"
		activation        = identifier + ".activation"
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		advertisement     = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"assets":["` + assetType + `"],"configurations":["` + vpnType + `"]}}}}},"Errors":[]}`
		initial           = `{"VisibleName":"Example VPN","HostName":"vpn.example.test","SubType":"com.example.vpn","Provider":{"ComposedIdentifier":"com.example.vpn.plugin {identifier \"com.example.vpn.plugin\" and anchor apple generic}"},"Authentication":{"Method":"Certificate","IdentityAssetReference":"` + assetIdentifier + `"},"OnDemand":{"Enabled":false}}`
	)
	f := newManagementFixture(t)
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	if err := mdmdb.New(pool).RecordMDMDeviceInformationTarget(ctx, mdmdb.RecordMDMDeviceInformationTargetParams{
		DeviceChannelID: f.channel.DeviceChannelID,
		Platform:        pgtype.Text{String: "macos", Valid: true},
		ModelFamily:     pgtype.Text{String: "Mac", Valid: true},
		OperatingSystem: pgtype.Text{String: "macOS", Valid: true},
		OsVersion:       pgtype.Text{String: "27.3", Valid: true},
		ModelIdentifier: pgtype.Text{String: "Mac14,2", Valid: true},
		UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	device := newSignedDDMFixtureDevice(t, f)
	report := func(body string) {
		t.Helper()
		out := device.send(t, device.channel, "status", []byte(body))
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	report(advertisement)

	// Supply a real, assigned reference without a password or a private key.
	assets := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), true, "https://assets.example.test").
		WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(uploadFixtureAssetCipher(t, f))
	result, err := assets.Save(ctx, f.identity.session, declarative.OperatorSaveRequest{
		DeclarationClass: "asset", DeclarationType: assetType, Identifier: assetIdentifier,
		Payload: []byte(`{}`), EnrolmentIDs: []string{f.identity.enrolment.String()},
		Asset: &declarative.OperatorAssetInput{ContentType: "application/json", Content: []byte(`{"ClientIdentifier":"fixture","DirectoryURL":"https://acme.example.test/directory","KeyType":"ECSECPrimeRandom","KeySize":256,"HardwareBound":false,"Subject":[[["CN","fixture"]]]}`)},
	}, "release-vpn-identity-fixture")
	if err != nil || result.Status != http.StatusOK {
		t.Fatalf("prepare the referenced identity asset: HTTP %d, %v", result.Status, err)
	}

	manifest := func() declarative.Manifest {
		t.Helper()
		out := device.checkIn(t, "declaration-items")
		var listed declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &listed) != nil || listed.DeclarationsToken == "" {
			t.Fatalf("signed declaration-items = HTTP %d, want a versioned manifest", out.Code)
		}
		return listed
	}
	fetch := func(items []declarative.Item, class, name, kind, payload string) string {
		t.Helper()
		out := device.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		var got, want map[string]any
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Type != kind || served.Identifier != name || served.ServerToken == "" ||
			json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(got, want) ||
			!slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) {
			t.Fatalf("signed fetch of %s = HTTP %d, want the listed revision and exact payload", name, out.Code)
		}
		return served.ServerToken
	}

	id := f.mustSave("", "configuration", vpnType, identifier, initial, "release-vpn-save")
	f.mustSave("", "activation", activationType, activation, activationPayload, "release-vpn-activate")
	first := manifest()
	firstToken := fetch(first.Declarations.Configurations, "configuration", identifier, vpnType, initial)
	activationToken := fetch(first.Declarations.Activations, "activation", activation, activationType, activationPayload)
	if !slices.ContainsFunc(first.Declarations.Assets, func(item declarative.Item) bool {
		return item.Identifier == assetIdentifier && item.ServerToken != ""
	}) {
		t.Fatal("signed VPN manifest omitted the referenced identity asset")
	}
	firstItem := f.read()[identifier]

	// Apple excludes this supported wire key on Mac. The ordinary edit is
	// otherwise identical to the valid assigned declaration.
	refused := strings.Replace(initial, `"Enabled":false`, `"Enabled":false,"DisableUserOverride":true`, 1)
	if status, _ := f.save(id, "configuration", vpnType, identifier, refused, "release-vpn-refuse"); status != http.StatusBadRequest {
		t.Fatalf("saving OnDemand.DisableUserOverride on macOS = HTTP %d, want 400", status)
	}
	if !reflect.DeepEqual(manifest(), first) || !reflect.DeepEqual(f.read()[identifier].RevisionID, firstItem.RevisionID) {
		t.Fatal("the unsupported edit changed the saved revision or signed manifest")
	}

	revised := strings.Replace(initial, "vpn.example.test", "vpn-next.example.test", 1)
	if got := f.mustSave(id, "configuration", vpnType, identifier, revised, "release-vpn-revise"); got != id {
		t.Fatal("editing the VPN created a new declaration")
	}
	after := manifest()
	token := fetch(after.Declarations.Configurations, "configuration", identifier, vpnType, revised)
	if token == firstToken || after.DeclarationsToken == first.DeclarationsToken ||
		fetch(after.Declarations.Activations, "activation", activation, activationType, activationPayload) != activationToken ||
		!slices.Equal(after.Declarations.Assets, first.Declarations.Assets) {
		t.Fatal("the VPN edit did not change just the configuration item and manifest tokens")
	}

	item := f.read()[identifier]
	if firstItem.RevisionID == nil || item.ID != id || item.RevisionID == nil || *item.RevisionID == *firstItem.RevisionID || len(item.Assignments) != 1 {
		t.Fatal("Owner read did not identify the edited VPN and its assignment")
	}
	row := item.Assignments[0]
	if row.EnrolmentID != f.identity.enrolment.String() || row.SentRevisionID == nil || *row.SentRevisionID != *item.RevisionID || row.SentAt == nil || row.Reported != nil {
		t.Fatalf("Owner read did not distinguish serving the revised VPN from a device report: %+v", row)
	}
	report(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[{"identifier":"` + identifier + `","server-token":"` + token + `","active":true,"valid":"valid"}],"assets":[],"management":[]}}},"Errors":[]}`)
	rows := f.read()[identifier].Assignments
	if len(rows) != 1 || rows[0].EnrolmentID != row.EnrolmentID {
		t.Fatal("Owner read did not retain the VPN assignment after status")
	}
	got := rows[0].Reported
	if got == nil || got.State != "matched" || got.RevisionID == nil || *got.RevisionID != *item.RevisionID ||
		got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
		t.Fatalf("Owner read did not match the signed status to the revised VPN: %+v", got)
	}
}
