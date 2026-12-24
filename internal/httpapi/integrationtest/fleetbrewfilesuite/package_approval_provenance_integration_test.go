package fleetbrewfilesuite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func TestPackageApprovalReadsCurrentCorrelationProvenance(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t, func(kit *agentKit, config *httpapi.RouterConfig, correlation *deviceread.Service) {
		config.MDMDevices = &httpapi.MDMDeviceRoutesConfig{Sessions: kit.sessions, Service: correlation, ExpectedOrigin: agentKitOrigin, ResponseBytes: 1 << 20}
	})
	mac := kit.unresolvedMac()
	seedApprovalDeviceFacts(t, kit, mac)
	kit.accepted("record the fixture's verified correlation", kit.agentResolves(mac, mac.device))
	reviewed := kit.group("Reviewed")
	kit.members(reviewed, "Reviewed", mac.device)
	pending, err := kit.submit(mac, kit.offer(reviewed, "required"))
	if err != nil || pending.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("synthetic approval request state = %q, err = %v", pending.State, err)
	}

	const requestsPath = "/api/v1/mdm/self-service/requests"
	devicePath := "/api/v1/devices/" + mac.device + "/mdm"
	readApproval := func() map[string]string {
		t.Helper()
		requests := kit.console(http.MethodGet, requestsPath, "", "")
		if requests.Code != http.StatusOK {
			t.Fatalf("approval read returned %d", requests.Code)
		}
		var page struct {
			Items []struct {
				ID, EnrolmentID, RevisionID, TargetVersion string
				CorrelationAuthor                          map[string]string
			}
		}
		if err := json.Unmarshal(requests.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
			t.Fatalf("expected one approval item: %v", err)
		}
		row := page.Items[0]
		if row.ID != pending.ID || row.EnrolmentID != mac.enrolment.String() || row.RevisionID != kit.revision || row.TargetVersion != "1.2.3" {
			t.Fatal("approval read did not preserve the exact request target and revision")
		}
		return row.CorrelationAuthor
	}
	if author := readApproval(); len(author) != 2 || author["kind"] != "agent-credential" || author["name"] != kit.grant.Token.Name {
		t.Fatal("approval read did not project just the agent credential name")
	}

	auditor := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Auditor)
	readAuditDevice := approvalAuditorDeviceRead(t, kit, auditor, devicePath)
	if author := readAuditDevice(); len(author) != 2 || author["kind"] != "agent-credential" || author["name"] != kit.grant.Token.Name {
		t.Fatal("auditor's device read did not project just the agent credential name")
	}
	// An agent credential reads what its Owner reads.
	for _, path := range []string{devicePath, requestsPath} {
		delegated := kit.agent(http.MethodGet, path, "")
		if delegated.Code != http.StatusOK || !bytes.Contains(delegated.Body.Bytes(), []byte(`"correlationAuthor"`)) {
			t.Fatalf("delegated GET %s left out the correlation author: HTTP %d", path, delegated.Code)
		}
	}

	const person = "Fixture Reviewer"
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE users SET display_name=$2,display_name_source='owner-maintained',display_name_updated_at=clock_timestamp(),display_name_updated_by_user_id=$1 WHERE id=$1`, kit.owner.UserID, person); err != nil {
		t.Fatal(err)
	}
	kit.accepted("record a person's newer binding through the ordinary resolver", kit.ownerResolves(mac, mac.device))
	for _, read := range []func() map[string]string{readApproval, readAuditDevice} {
		if author := read(); len(author) != 3 || author["kind"] != "user" || author["name"] != person || author["userId"] != kit.owner.UserID {
			t.Fatal("read did not project the latest human correlation author")
		}
	}
	kit.accepted("remove the binding through the ordinary resolver", kit.ownerResolves(mac, "null"))
	if readApproval() != nil || readAuditDevice() != nil {
		t.Fatal("a read still attributes a binding after it was removed")
	}
}

// The offer fixture's partial tuple is enough to resolve a correlation but is
// not a device facts document. Publish a complete synthetic v2 head for GET.
func seedApprovalDeviceFacts(t *testing.T, kit *offerKit, mac offerMac) {
	t.Helper()
	facts := `{"hashRevision":"brewmdm.device-facts/v2","collectedAt":"2026-10-01T12:00:00Z","operatingSystem":{"name":"macOS","version":"26.0","build":"25B78"},` +
		`"hardware":{"modelIdentifier":"MacBookPro18,1","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"` + mac.device + `"},` +
		`"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},` +
		`"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null,"daemonPrivacyGrants":{"fullDiskAccess":"granted","appManagement":"denied"}},` +
		`"configurationProfiles":[],"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}}`
	observation := uuid.New()
	digest := sha256.Sum256([]byte(facts))
	db := kit.h.MigrationPool()
	if _, err := db.Exec(kit.ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,clock_timestamp(),clock_timestamp(),$3,$4::jsonb)`, observation, mac.device, digest[:], facts); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(kit.ctx, `UPDATE device_fact_heads SET observation_id=$2,collected_at=clock_timestamp(),accepted_at=clock_timestamp() WHERE device_id=$1`, mac.device, observation); err != nil {
		t.Fatal(err)
	}
}

func approvalAuditorDeviceRead(t *testing.T, kit *offerKit, actor auth.Session, path string) func() map[string]string {
	t.Helper()
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, actor.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	return func() map[string]string {
		t.Helper()
		r := kit.request(http.MethodGet, path, "", "")
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		r.Header.Set("Origin", agentKitOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		w := kit.serve(r)
		if w.Code != http.StatusOK {
			t.Fatalf("auditor device read returned %d", w.Code)
		}
		var out struct {
			MDM struct{ CorrelationAuthor map[string]string }
		}
		kit.decode(w, &out)
		return out.MDM.CorrelationAuthor
	}
}
