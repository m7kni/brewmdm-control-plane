package deviceread_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// certificate returns a self-signed certificate's DER bytes.
func certificate(t *testing.T, name string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(255), Subject: pkix.Name{CommonName: name, Organization: []string{"private-organisation"}}, NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func certificateItem(name string, der []byte, identity bool) string {
	return "<dict><key>CommonName</key><string>" + name + "</string><key>IsIdentity</key><" + strconv.FormatBool(identity) + "/><key>Data</key><data>" + base64.StdEncoding.EncodeToString(der) + "</data></dict>"
}

func fingerprint(der []byte) string { sum := sha256.Sum256(der); return hex.EncodeToString(sum[:]) }

// Source: docs/api/reference/mdm-enrolments.md,
// GET /api/v1/mdm/enrolments/{enrolmentId}: "Inventory requires exact current
// acknowledged queue/result ownership". The reply keys are Apple's (Apple
// schema, mdm/commands/information.device.yaml).
func TestContractInventoryFollowsTheCurrentAnswer(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d, other := c.device(deviceSpec{}), c.device(deviceSpec{})
	value := func(d device, name string) string {
		t.Helper()
		for _, item := range c.detail(d).Inventory.Items {
			if item.Name == name {
				return string(item.Value)
			}
		}
		return "missing"
	}
	if got := c.detail(d).Inventory.Status; got != "unavailable" {
		t.Errorf("inventory before an answer = %q, want unavailable", got)
	}
	c.answer(d, "DeviceInformation", "<key>QueryResponses</key><dict><key>DeviceName</key><string>First name</string><key>BatteryLevel</key><real>0.5</real><key>WiFiMAC</key><string>02:00:00:00:00:01</string><key>IsSupervised</key><true/></dict>")
	for name, want := range map[string]string{"DeviceName": `"First name"`, "BatteryLevel": "0.5", "WiFiMAC": `"02:00:00:00:00:01"`, "IsSupervised": "true"} {
		if got := value(d, name); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	wantValue(t, "listed name", c.summary(d).DeviceName, "First name")
	if got := value(other, "DeviceName"); got == `"First name"` {
		t.Error("one device's answer appears on another")
	}
	latest := c.answer(d, "DeviceInformation", "<key>QueryResponses</key><dict><key>DeviceName</key><string>Second name</string></dict>")
	if got := value(d, "DeviceName"); got != `"Second name"` {
		t.Errorf("name after a second answer = %s", got)
	}
	// Authenticate clears the queue, so no earlier answer is current.
	c.exec("DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1", d.id)
	if got := value(d, "DeviceName"); got == `"Second name"` {
		t.Errorf("answer to %s is still shown after its command left the queue", latest)
	}
}

// Source: Apple schema, mdm/commands/information.device.yaml: BatteryLevel is
// "between 0.0 and 1.0, or -1.0 if MDM can't determine the battery level", and
// the capacities are decimal gigabytes from macOS 12 (binary before it).
// docs/mdm-device-information-key-audit.md: "Apple's -1 means unknown".
func TestContractInventoryValues(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	values := func(d device, answer string) map[string]string {
		t.Helper()
		c.answer(d, "DeviceInformation", "<key>QueryResponses</key><dict><key>DeviceName</key><string>Mac</string>"+answer+"</dict>")
		got := map[string]string{}
		for _, item := range c.detail(d).Inventory.Items {
			got[item.Name] = string(item.Value)
		}
		if got["DeviceName"] != `"Mac"` {
			t.Errorf("after %s the record holds %v, want the name", answer, got)
		}
		return got
	}
	d := c.device(deviceSpec{})
	for reported, want := range map[string]string{"<real>0</real>": "0", "<real>1</real>": "1", "<real>0.25</real>": "0.25", "<real>-1</real>": "", "<real>-1.0</real>": ""} {
		if got := values(d, "<key>BatteryLevel</key>"+reported)["BatteryLevel"]; got != want {
			t.Errorf("battery level %s = %q, want %q", reported, got, want)
		}
	}
	const storage = "<key>DeviceCapacity</key><real>494.5</real><key>AvailableDeviceCapacity</key><real>12.25</real>"
	if got := values(d, storage); got["DeviceCapacity"] != "494.5" || got["AvailableDeviceCapacity"] != "12.25" {
		t.Errorf("storage = %v", got)
	}
	if got := values(c.device(deviceSpec{version: "11.7"}), storage)["DeviceCapacity"]; got != "" {
		t.Errorf("binary capacity %s is shown as gigabytes", got)
	}
	if got := values(c.device(iPhone("27.0", true)), "<key>LastCloudBackupDate</key><date>2026-12-01T10:00:00Z</date><key>IsCloudBackupEnabled</key><false/>"); got["LastCloudBackupDate"] != `"2026-12-01T10:00:00Z"` || got["IsCloudBackupEnabled"] != "false" {
		t.Errorf("backup = %v", got)
	}
}

// Source: docs/mdm-inventory.md, "Certificate inventory".
func TestContractEnrolmentCertificates(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d := c.device(deviceSpec{})
	if got := c.detail(d).Certificates; got.Status != "unavailable" || len(got.Items) != 0 {
		t.Errorf("certificates before a report = %+v, want unavailable", got)
	}
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	valid, expiring, expired := certificate(t, "valid", now.Add(31*day)), certificate(t, "expiring", now.Add(29*day)), certificate(t, "expired", now.Add(-time.Minute))
	broken := []byte("not a certificate")
	c.answer(d, "CertificateList", "<key>CertificateList</key><array>"+certificateItem("broken", broken, false)+certificateItem("valid", valid, true)+certificateItem("expired", expired, false)+certificateItem("expiring", expiring, false)+"</array>")
	got := c.detail(d).Certificates
	if got.Status != "observed" || got.Truncated || got.ExpiryWarningSeconds != int64(30*day/time.Second) || len(got.Items) != 4 {
		t.Fatalf("certificates = %+v, want four observed", got)
	}
	var order []string
	for _, item := range got.Items {
		order = append(order, item.Expiry)
	}
	if !slices.Equal(order, []string{"expired", "expiring", "valid", "unknown"}) {
		t.Errorf("order = %v, want soonest expiry first and the unreadable one last", order)
	}
	first, last := got.Items[2], got.Items[3]
	wantValue(t, "common name", first.CommonName, "valid")
	wantValue(t, "is identity", first.IsIdentity, true)
	wantValue(t, "fingerprint", first.SHA256, fingerprint(valid))
	if first.State != "parsed" || first.NotAfter == nil || !first.NotAfter.Equal(now.Add(31*day)) || first.NotBefore == nil || first.Subject == nil || first.Issuer == nil || first.SerialNumber == nil {
		t.Errorf("parsed certificate = %+v", first)
	}
	if last.State != "unreadable" || last.NotAfter != nil {
		t.Errorf("unreadable certificate = %+v", last)
	}
	wantValue(t, "unreadable common name", last.CommonName, "broken")
	wantValue(t, "unreadable fingerprint", last.SHA256, fingerprint(broken))

	// "A reply replaces that enrolment's CertificateList certificates."
	c.answer(d, "CertificateList", "<key>CertificateList</key><array>"+certificateItem("expired", expired, false)+"</array>")
	if got := c.detail(d).Certificates; len(got.Items) != 1 || got.Items[0].Expiry != "expired" {
		t.Errorf("certificates after a second reply = %+v, want the expired one", got)
	}
	c.answer(d, "CertificateList", "<key>CertificateList</key><array/>")
	if got := c.detail(d).Certificates; got.Status != "observed" || len(got.Items) != 0 {
		t.Errorf("certificates after an empty reply = %+v, want observed and none", got)
	}
	// "counts while its command is still acknowledged on the enrolment's
	// queue, which Authenticate clears".
	c.exec("DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1", d.id)
	if got := c.detail(d).Certificates; got.Status != "unavailable" {
		t.Errorf("certificates after a new Authenticate = %+v, want unavailable", got)
	}
}

// Source: Apple schema, mdm/commands/application.installed.list.yaml: the
// response keys, and "managed apps only" for a User Enrollment. The other
// platforms' null, and the status words, are the published API schema
// (MDMFleetEnrolmentDetail in internal/httpapi/mdm_enrolment_read_openapi.go).
func TestContractInstalledApplications(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	mac, phone := c.device(deviceSpec{}), c.device(iPhone("27.0", true))
	if got := c.detail(mac).InstalledApplications; got != nil {
		t.Errorf("Mac applications = %+v, want null", got)
	}
	if got := c.detail(phone).InstalledApplications; got == nil || got.Status != "unavailable" || len(got.Items) != 0 {
		t.Errorf("applications before an answer = %+v, want unavailable", got)
	}
	c.answer(phone, "InstalledApplicationList", "<key>InstalledApplicationList</key><array><dict><key>Identifier</key><string>com.example.app</string><key>Name</key><string>Example</string><key>ShortVersion</key><string>1.2</string><key>Version</key><string>12</string><key>IsManaged</key><false/><key>private-key</key><string>secret</string></dict></array>")
	got := c.detail(phone).InstalledApplications
	if got == nil || got.Status != "observed" || got.ObservedAt == nil || got.ObservedCount != 1 || len(got.Items) != 1 {
		t.Fatalf("applications = %+v, want one observed", got)
	}
	item, err := json.Marshal(got.Items[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"com.example.app", "Example", "1.2"} {
		if !bytes.Contains(item, []byte(want)) {
			t.Errorf("application = %s, want %s in it", item, want)
		}
	}
	if found := containsAny(string(item), "secret", "private-key"); found != "" {
		t.Errorf("application shows %q, which is not an Apple response key", found)
	}
	// The same schema: "The last acknowledged InstalledApplicationList reply",
	// and "queueing or failing a query does not change the time".
	answered := c.detail(phone).InventoryAnswers["InstalledApplicationList"]
	refused := c.queueCommand(phone, "InstalledApplicationList", "")
	c.poll(phone, "", "Idle", "")
	c.poll(phone, refused, "Error", "<key>ErrorChain</key><array/>")
	if detail := c.detail(phone); len(detail.InstalledApplications.Items) != 1 || answered == nil || !answered.Equal(*detail.InventoryAnswers["InstalledApplicationList"]) {
		t.Errorf("after a refused query: %+v answered %v, want the earlier answer from %v", detail.InstalledApplications, detail.InventoryAnswers, answered)
	}
	c.answer(phone, "InstalledApplicationList", "<key>InstalledApplicationList</key><array/>")
	if got := c.detail(phone).InstalledApplications; got == nil || got.Status != "observed" || len(got.Items) != 0 {
		t.Errorf("applications after an empty answer = %+v, want observed and none", got)
	}
}

// Source: Apple schema, mdm/commands/classroom.user.list.yaml: iOS needs a
// Shared iPad; UserName, IsLoggedIn, HasDataToSync, DataQuota and DataUsed.
// The published API schema (MDMFleetEnrolmentDetail) wants "a valid list,
// including an explicit empty list", and null for no answer.
func TestContractSharedIPadRoster(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	shared, personal := c.device(iPad("27.0", true)), c.device(iPad("27.0", false))
	if got := c.detail(personal).SharedIPadRoster; got != nil {
		t.Errorf("roster of an ordinary iPad = %+v, want none", got)
	}
	if got := c.detail(shared).SharedIPadRoster; got == nil || got.ObservedAt != nil || got.Users != nil {
		t.Errorf("roster before an answer = %+v, want null fields", got)
	}
	c.answer(shared, "UserList", "<key>Users</key><array><dict><key>UserName</key><string>learner</string><key>IsLoggedIn</key><true/><key>HasDataToSync</key><false/><key>DataQuota</key><integer>9007199254740993</integer><key>DataUsed</key><integer>5</integer></dict></array>")
	got := c.detail(shared).SharedIPadRoster
	if got == nil || got.ObservedAt == nil || len(got.Users) != 1 {
		t.Fatalf("roster = %+v, want one person", got)
	}
	user := got.Users[0]
	if user.UserName != "learner" {
		t.Errorf("user name = %q", user.UserName)
	}
	wantValue(t, "signed in", user.IsLoggedIn, true)
	wantValue(t, "data to sync", user.HasDataToSync, false)
	wantValue(t, "quota", user.DataQuotaBytes, "9007199254740993")
	wantValue(t, "used", user.DataUsedBytes, "5")
	second := c.device(iPad("27.0", true))
	c.answer(second, "UserList", "<key>Users</key><array><dict><key>UserName</key><string>teacher</string></dict><dict><key>UserName</key><string>assistant</string></dict></array>")
	if got := c.detail(second).SharedIPadRoster; got == nil || len(got.Users) != 2 || got.Users[0].UserName != "teacher" || got.Users[1].UserName != "assistant" || got.Users[0].IsLoggedIn != nil {
		t.Errorf("second roster = %+v, want its own two people", got)
	}
	if got := c.detail(shared).SharedIPadRoster; got == nil || len(got.Users) != 1 {
		t.Errorf("first roster after another iPad answered = %+v, want one person", got)
	}
	c.answer(shared, "UserList", "<key>Users</key><array/>")
	if got := c.detail(shared).SharedIPadRoster; got == nil || got.ObservedAt == nil || got.Users == nil || len(got.Users) != 0 {
		t.Errorf("roster after an empty answer = %+v, want an empty list", got)
	}
}

func (c *contract) commands(d device, cursor, commandUUID string) deviceread.CommandHistoryPage {
	c.t.Helper()
	page, err := c.service.CommandHistory(c.t.Context(), c.owner, d.id.String(), cursor, commandUUID, c.limits)
	if err != nil {
		c.t.Fatal(err)
	}
	return page
}

func (c *contract) command(d device, commandUUID string) deviceread.CommandHistoryItem {
	c.t.Helper()
	page := c.commands(d, "", commandUUID)
	if len(page.Commands) != 1 || page.Commands[0].CommandUUID != commandUUID {
		c.t.Fatalf("command %s = %+v", commandUUID, page)
	}
	return page.Commands[0]
}

// Source: issue #2874, AC1 (the state names) and docs/api/reference/
// mdm-enrolments.md, GET .../commands: "Sent means the server offered the
// command", the failure's domain and code, and "never raw device text or
// command bodies". NotNow is Apple's deferral (Apple schema,
// mdm/checkin and the command response Status).
func TestContractCommandHistoryStates(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d := c.device(deviceSpec{supervised: true})
	state := func(what, id, want string) deviceread.CommandHistoryItem {
		t.Helper()
		got := c.command(d, id)
		if got.State != want {
			t.Errorf("%s command = %q, want %q", what, got.State, want)
		}
		if failed := want == "failed"; failed != (got.Failure != nil) && want != "expired" && want != "parked" {
			t.Errorf("%s command failure = %+v", what, got.Failure)
		}
		return got
	}
	id := c.queueCommand(d, "RestartDevice", "")
	if got := state("new", id, "queued"); got.RequestType != "RestartDevice" || got.QueuedAt.IsZero() {
		t.Errorf("command = %+v", got)
	}
	c.poll(d, "", "Idle", "")
	state("offered", id, "sent")
	c.poll(d, id, "Acknowledged", "")
	state("answered", id, "acknowledged")

	failed := c.queueCommand(d, "RestartDevice", "")
	c.poll(d, "", "Idle", "")
	c.poll(d, failed, "Error", "<key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>12021</integer><key>ErrorDomain</key><string>MCMDMErrorDomain</string><key>LocalizedDescription</key><string>private-device-text</string><key>USEnglishDescription</key><string>private-device-text</string></dict></array>")
	got := state("refused", failed, "failed")
	if got.Failure == nil {
		t.Fatal("the refused command has no failure")
	}
	wantValue(t, "error domain", got.Failure.Domain, "MCMDMErrorDomain")
	wantValue(t, "error code", got.Failure.Code, "12021")
	if got.Failure.Reason == "" || containsAny(got.Failure.Reason, "private-device-text") != "" {
		t.Errorf("reason = %q, want safe wording", got.Failure.Reason)
	}

	deferred := c.queueCommand(d, "RestartDevice", "")
	c.poll(d, "", "Idle", "")
	c.poll(d, deferred, "NotNow", "")
	state("NotNow", deferred, "deferred")

	for reason, want := range map[string]string{"expired": "expired", "secret-unavailable": "parked"} {
		parked := c.queueCommand(d, "RestartDevice", "")
		c.exec("UPDATE mdm_enrolment_queue q SET state='parked', parked_at=clock_timestamp(), park_reason=$2 FROM mdm_commands m WHERE m.id=q.command_id AND m.command_uuid=$1", parked, reason)
		state(reason, parked, want)
	}
}

// Source: docs/api/reference/mdm-enrolments.md, GET .../commands: "A Settings
// command is failed when the device acknowledged it but refused a setting
// inside it, and the reason names that setting". The answer's Settings array
// is Apple's (Apple schema, mdm/commands/settings.yaml and its example); the
// domain and code are issue #4539, AC1.
func TestContractCommandHistorySettingsRefusal(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d := c.device(deviceSpec{supervised: true})
	send := func(body string) deviceread.CommandHistoryItem {
		t.Helper()
		id := c.queueCommand(d, "Settings", "<key>Settings</key><array><dict><key>Item</key><string>Bluetooth</string><key>Enabled</key><true/></dict><dict><key>Item</key><string>DeviceName</string><key>DeviceName</key><string>private-name</string></dict></array>")
		c.poll(d, "", "Idle", "")
		c.poll(d, id, "Acknowledged", "<key>Settings</key><array>"+body+"</array>")
		return c.command(d, id)
	}
	const accepted = "<dict><key>Item</key><string>Bluetooth</string><key>Status</key><string>Acknowledged</string></dict>"
	if got := send(accepted); got.State != "acknowledged" || got.Failure != nil {
		t.Errorf("accepted settings = %+v", got)
	}
	got := send(accepted + "<dict><key>Item</key><string>DeviceName</string><key>Status</key><string>Error</string><key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>42</integer><key>ErrorDomain</key><string>MCSettingsErrorDomain</string><key>LocalizedDescription</key><string>private-device-text</string></dict></array></dict>")
	if got.State != "failed" || got.Failure == nil {
		t.Fatalf("refused setting = %+v, want failed", got)
	}
	wantValue(t, "error domain", got.Failure.Domain, "MCSettingsErrorDomain")
	wantValue(t, "error code", got.Failure.Code, "42")
	if containsAny(got.Failure.Reason, "DeviceName", "Device name", "device name") == "" || containsAny(got.Failure.Reason, "Bluetooth", "private-name", "private-device-text") != "" {
		t.Errorf("reason = %q, want only the refused setting named", got.Failure.Reason)
	}
}

// Source: docs/api/reference/mdm-enrolments.md, GET .../commands: "Newest queue
// time first. A single cursor continues the list; alternatively commandUuid
// finds the exact row", for "an exact device enrolment".
func TestContractCommandHistoryPages(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d, other := c.device(deviceSpec{}), c.device(deviceSpec{})
	var want []string
	for range 5 {
		want = append(want, c.queueCommand(d, "RestartDevice", ""))
	}
	slices.Reverse(want)
	foreign := c.queueCommand(other, "RestartDevice", "")
	c.limits.PageItems = 2
	history := func() (got []string) {
		t.Helper()
		for cursor := ""; ; {
			page := c.commands(d, cursor, "")
			if len(page.Commands) > 2 {
				t.Errorf("page holds %d commands, over the 2 allowed", len(page.Commands))
			}
			for _, item := range page.Commands {
				got = append(got, item.CommandUUID)
			}
			if page.NextCursor == nil || len(got) > len(want) {
				return got
			}
			cursor = *page.NextCursor
		}
	}
	if got := history(); !slices.Equal(got, want) {
		t.Errorf("history = %v, want %v", got, want)
	}
	// "Unavailable or response budget exceeded": a page is cut to its bytes and
	// refused when one command cannot fit.
	limits := c.limits
	c.limits.PageItems = 5
	whole, err := json.Marshal(c.commands(d, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	c.limits.ResponseBytes = uint64(len(whole))
	if page := c.commands(d, "", ""); len(page.Commands) != 5 {
		t.Errorf("history that fits exactly holds %d commands, want 5", len(page.Commands))
	}
	c.limits.ResponseBytes--
	if page := c.commands(d, "", ""); len(page.Commands) != 4 || page.NextCursor == nil || c.commands(d, *page.NextCursor, "").Commands[0].CommandUUID != want[4] {
		t.Errorf("byte-bounded history = %+v, want four commands and a cursor to the last", page)
	}
	c.limits.ResponseBytes = 40
	_, err = c.service.CommandHistory(t.Context(), c.owner, d.id.String(), "", "", c.limits)
	wantError(t, "a command that cannot fit", err, deviceread.ErrUnavailable)
	c.limits = limits

	if page := c.commands(d, "", foreign); len(page.Commands) != 0 {
		t.Errorf("another device's command = %+v, want none", page.Commands)
	}
	// Commands queued in one transaction share a time. Each is still listed
	// once, in one order.
	c.exec("UPDATE mdm_enrolment_queue SET created_at=now() WHERE enrolment_id=$1", d.id)
	if got := history(); !slices.Equal(got, want) {
		t.Errorf("history with one queue time = %v, want %v", got, want)
	}
	cursor := c.commands(d, "", "").NextCursor
	if cursor == nil {
		t.Fatal("the first page has no cursor")
	}
	for what, args := range map[string][3]string{"both selectors": {d.id.String(), *cursor, want[0]}, "cursor": {d.id.String(), "bad", ""}, "enrolment": {"bad", "", ""}} {
		_, err := c.service.CommandHistory(t.Context(), c.owner, args[0], args[1], args[2], c.limits)
		wantError(t, what, err, deviceread.ErrInvalidInput)
	}
	_, err = c.service.CommandHistory(t.Context(), c.owner, uuid.NewString(), "", "", c.limits)
	wantError(t, "unknown enrolment", err, deviceread.ErrNotFound)
}

// Source: docs/api/reference/mdm.md, GET /api/v1/mdm/fleet-certificates:
// "earliest expiry first", masked references, no full distinguished names, and
// "Narrow fleet read tokens are not accepted"; the 30 day window is
// docs/mdm-service-certificates.md.
func TestContractFleetCertificates(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	settings := runtimesettings.NewStore(c.h.ApplicationPool(), runtimesettings.Shipped)
	read := func(session auth.Session, filter deviceread.FleetCertificateFilter) (deviceread.FleetCertificatePage, error) {
		return c.service.FleetCertificates(t.Context(), session, filter, c.limits, settings, runtimesettings.CertificateExpiryThreshold)
	}
	mac, phone, gone := c.device(deviceSpec{serial: "MACSERIAL"}), c.device(iPhone("27.0", true)), c.device(deviceSpec{})
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	certificates := map[string][]byte{"expired": certificate(t, "expired", now.Add(-day)), "expiring": certificate(t, "expiring", now.Add(29*day)), "valid": certificate(t, "valid", now.Add(31*day))}
	c.answer(mac, "CertificateList", "<key>CertificateList</key><array>"+certificateItem("valid", certificates["valid"], false)+certificateItem("expired", certificates["expired"], false)+certificateItem("broken", []byte("x"), false)+"</array>")
	c.answer(phone, "CertificateList", "<key>CertificateList</key><array>"+certificateItem("expiring", certificates["expiring"], false)+"</array>")
	c.answer(gone, "CertificateList", "<key>CertificateList</key><array>"+certificateItem("gone", certificate(t, "gone", now.Add(day)), false)+"</array>")
	c.retire(gone)

	page, err := read(c.owner, deviceread.FleetCertificateFilter{})
	if err != nil {
		t.Fatal(err)
	}
	order := []string{"expired", "expiring", "valid"}
	if page.ThresholdDays != 30 || page.NextCursor != nil || len(page.Items) != 3 {
		t.Fatalf("fleet certificates = %+v, want three with a 30 day window", page)
	}
	for i, state := range order {
		item, owner := page.Items[i], mac.id
		if state == "expiring" {
			owner = phone.id
		}
		if item.State != state || item.EnrolmentID != owner || item.Fingerprint != fingerprint(certificates[state]) {
			t.Errorf("certificate %d = %+v, want the %s one", i, item, state)
		}
		wantValue(t, "subject common name", item.SubjectCN, state)
	}
	wantValue(t, "serial number", page.Items[0].SerialNumber, "MACSERIAL")
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	if containsAny(string(encoded), "private-organisation") != "" {
		t.Errorf("report shows a full distinguished name: %s", encoded)
	}
	for _, state := range order {
		page, err := read(c.owner, deviceread.FleetCertificateFilter{State: state})
		if err != nil || len(page.Items) != 1 || page.Items[0].State != state {
			t.Errorf("state %s = %+v, %v, want one", state, page.Items, err)
		}
	}
	page, err = read(c.owner, deviceread.FleetCertificateFilter{Issuer: *page.Items[1].Issuer})
	if err != nil || len(page.Items) != 1 || page.Items[0].State != "expiring" {
		t.Errorf("one issuer = %+v, %v", page.Items, err)
	}
	c.limits.PageItems = 1
	var got []string
	for cursor := ""; len(got) < 5; {
		page, err := read(c.owner, deviceread.FleetCertificateFilter{Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			got = append(got, item.State)
		}
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	if !slices.Equal(got, order) {
		t.Errorf("pages of one = %v, want %v", got, order)
	}
	_, err = read(c.owner, deviceread.FleetCertificateFilter{State: "stale"})
	wantError(t, "unknown state", err, deviceread.ErrInvalidInput)
	narrow := c.owner
	narrow.ReadGrant = &auth.ReadGrant{}
	_, err = read(narrow, deviceread.FleetCertificateFilter{})
	wantError(t, "narrow read token", err, deviceread.ErrForbidden)
	revoked := c.session("admin")
	c.exec("UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1", revoked.ID)
	_, err = read(revoked, deviceread.FleetCertificateFilter{})
	wantError(t, "revoked session", err, deviceread.ErrForbidden)
}
