package deviceread_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

// Source: docs/api/reference/mdm-enrolments.md, GET /api/v1/mdm/enrolments:
// the state set, "A retired enrolment is listed only under retired and all,
// even when it is also checked out", and "Device-channel enrolments without
// a verified agent link".
func TestContractEnrolmentListStates(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	active, disabled, checkedOut, retired, retiredCheckedOut := c.device(deviceSpec{}), c.device(deviceSpec{}), c.device(deviceSpec{}), c.device(deviceSpec{}), c.device(deviceSpec{})
	c.disable(disabled)
	c.checkOut(checkedOut)
	c.retire(retired)
	c.checkOut(retiredCheckedOut)
	c.retire(retiredCheckedOut)
	uncorrelated, conflict := c.device(deviceSpec{}), c.device(deviceSpec{})
	c.correlate(uncorrelated, "uncorrelated")
	c.correlate(conflict, "conflict")
	suggested := c.device(deviceSpec{})
	c.correlate(suggested, "high")
	c.correlate(c.device(deviceSpec{}), "verified")
	// A user channel is not a device-channel enrolment.
	user := uuid.New()
	c.exec(`INSERT INTO mdm_users (user_channel_id, device_channel_id) VALUES ('person', $1)`, active.channel)
	c.exec(`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, $2||':person', $2, 'person', 'user', 'com.example.mdm', 'magic', 'aa', true, 1)`, user, active.channel)

	wantDevices(t, "no state", c.list("", ""), active, uncorrelated, conflict, suggested)
	wantDevices(t, "active", c.list(deviceread.EnrolmentListActive, ""), active, uncorrelated, conflict, suggested)
	wantDevices(t, "disabled", c.list(deviceread.EnrolmentListDisabled, ""), disabled)
	wantDevices(t, "checked-out", c.list(deviceread.EnrolmentListCheckedOut, ""), checkedOut)
	wantDevices(t, "retired", c.list(deviceread.EnrolmentListRetired, ""), retired, retiredCheckedOut)
	wantDevices(t, "all", c.list(deviceread.EnrolmentListAll, ""), active, disabled, checkedOut, retired, retiredCheckedOut, uncorrelated, conflict, suggested)

	for d, want := range map[device]string{active: "active", disabled: "disabled", checkedOut: "checked-out", retired: "retired", retiredCheckedOut: "retired"} {
		if got := c.summary(d).State; got != want {
			t.Errorf("listed state = %q, want %q", got, want)
		}
		if got := c.detail(d).Enrolment.State; got != want {
			t.Errorf("record state = %q, want %q", got, want)
		}
	}
	_, err := c.service.Enrolments(t.Context(), c.owner, "", "stale", c.limits)
	wantError(t, "a state outside the closed set", err, deviceread.ErrInvalidInput)
}

// Source: docs/api/reference/mdm-enrolments.md, GET /api/v1/mdm/enrolments:
// the closed state set.
func TestContractEnrolmentListStateValues(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"active", "disabled", "checked-out", "retired", "all"} {
		if state, ok := deviceread.ParseEnrolmentListState(value); !ok || string(state) != value {
			t.Errorf("state %q = %q, %v", value, state, ok)
		}
	}
	for _, value := range []string{"", "Active", "checked_out", "enabled"} {
		if _, ok := deviceread.ParseEnrolmentListState(value); ok {
			t.Errorf("state %q was accepted", value)
		}
	}
}

// Source: docs/api/reference/mdm-enrolments.md, GET /api/v1/mdm/enrolments:
// "Ascending UUID keyset; single nonempty cursor is the last returned canonical
// enrolment UUID", "responseBytes bounded with adaptive cutting" and "Refuse a
// row that cannot fit".
func TestContractEnrolmentListPages(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	var want []uuid.UUID
	for _, n := range []int{4, 1, 3, 2} {
		c.device(deviceSpec{id: enrolmentID(n)})
	}
	for n := 1; n <= 4; n++ {
		want = append(want, uuid.MustParse(enrolmentID(n)))
	}
	walk := func(limits adminapi.Limits) (pages [][]uuid.UUID) {
		t.Helper()
		cursor := ""
		for range 10 {
			page, err := c.service.Enrolments(t.Context(), c.owner, cursor, "", limits)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(page)
			if err != nil {
				t.Fatal(err)
			}
			if uint64(len(encoded)) > limits.ResponseBytes {
				t.Errorf("page is %d bytes, over the %d allowed", len(encoded), limits.ResponseBytes)
			}
			ids := listed(page)
			pages = append(pages, ids)
			if page.NextCursor == nil {
				return pages
			}
			if last := ids[len(ids)-1].String(); *page.NextCursor != last {
				t.Fatalf("cursor = %s, want the last returned enrolment %s", *page.NextCursor, last)
			}
			cursor = *page.NextCursor
		}
		t.Fatal("the list never ended")
		return nil
	}
	limits := c.limits
	limits.PageItems, limits.CursorUTF8Bytes = 2, uint64(len(enrolmentID(1)))
	if pages := walk(limits); len(pages) != 2 || !slices.Equal(slices.Concat(pages...), want) {
		t.Errorf("pages of two = %v, want %v in two pages", pages, want)
	}
	limits.PageItems = 3
	if pages := walk(limits); len(pages) != 2 || len(pages[0]) != 3 || !slices.Equal(slices.Concat(pages...), want) {
		t.Errorf("pages of three = %v, want three then one of %v", pages, want)
	}

	one, err := c.service.Enrolments(t.Context(), c.owner, enrolmentID(3), "", c.limits)
	if err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(one)
	if err != nil {
		t.Fatal(err)
	}
	limits = c.limits
	limits.ResponseBytes = uint64(len(row))
	if exact, err := c.service.Enrolments(t.Context(), c.owner, enrolmentID(3), "", limits); err != nil || len(exact.Enrolments) != 1 {
		t.Errorf("a page that fits exactly = %+v, %v, want one enrolment", exact, err)
	}
	limits.ResponseBytes = uint64(len(row)) * 5 / 2
	if pages := walk(limits); len(pages) < 2 || !slices.Equal(slices.Concat(pages...), want) {
		t.Errorf("byte-bounded pages = %v, want every enrolment over several pages", pages)
	}
	limits.ResponseBytes = uint64(len(row)) / 2
	_, err = c.service.Enrolments(t.Context(), c.owner, "", "", limits)
	wantError(t, "a row that cannot fit", err, deviceread.ErrUnavailable)

	for _, cursor := range []string{"not-a-uuid", "00000001-0000-4000-8000-00000000000A", uuid.Nil.String()} {
		_, err := c.service.Enrolments(t.Context(), c.owner, cursor, "", c.limits)
		wantError(t, "cursor "+cursor, err, deviceread.ErrInvalidInput)
	}
}

// Source: docs/api/reference/mdm-enrolments.md, GET /api/v1/mdm/enrolments:
// "Search is literal, case-insensitive and applies before pagination to the
// displayed name, ID, OS version and visible serial number, and for browser
// sessions to the existing inventory search terms".
func TestContractEnrolmentSearch(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	first := c.device(deviceSpec{id: enrolmentID(1), version: "26.9", serial: "FIRSTSERIAL"})
	named := c.device(deviceSpec{id: enrolmentID(2), version: "27.1", serial: "SECONDSERIAL"})
	c.answer(named, "DeviceInformation", `<key>QueryResponses</key><dict><key>DeviceName</key><string>Studio 100% Mac_1</string><key>BatteryLevel</key><real>0.45</real><key>WiFiMAC</key><string>02:00:00:aa:bb:cc</string></dict>`)

	for search, want := range map[string][]device{
		"studio":            {named},
		"STUDIO 100%":       {named},
		"mac_1":             {named},
		"macx1":             nil,
		"%":                 {named},
		"_":                 {named},
		"secondserial":      {named},
		"serial":            {first, named},
		"26.9":              {first},
		"00000001-0000":     {first},
		"02:00:00:AA:BB:CC": {named},
		"45%":               {named},
		"nothing like it":   nil,
	} {
		wantDevices(t, "search "+search, c.list("", search), want...)
	}

	limits := c.limits
	// Unconfirmed: search text over the cursor bound, or not text, is refused.
	for _, search := range []string{strings.Repeat("a", int(limits.CursorUTF8Bytes)+1), "\xff", "a\x00"} { // #nosec G115 -- the limits authority keeps it small.
		_, err := c.service.SearchEnrolments(t.Context(), c.owner, "", "", search, limits)
		wantError(t, "unusable search", err, deviceread.ErrInvalidInput)
	}
	limits.PageItems = 1
	page, err := c.service.SearchEnrolments(t.Context(), c.owner, "", "", "studio", limits)
	if err != nil {
		t.Fatal(err)
	}
	wantDevices(t, "first page of a search", listed(page), named)
	wantNull(t, "cursor after the only match", page.NextCursor)
}

// Source: docs/api/reference/mdm-enrolments.md: "FleetRead is reauthorized in
// the page transaction". Every preset role holds fleet.read
// (docs/design/custom-rbac-and-sensitive-access-audit.md, section 4).
func TestContractReadsReauthorise(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d := c.device(deviceSpec{})
	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		page, err := c.service.Enrolments(t.Context(), c.session(role), "", "", c.limits)
		if err != nil {
			t.Errorf("%s: %v", role, err)
			continue
		}
		wantDevices(t, role, listed(page), d)
	}
	for name, end := range map[string]string{
		"revoked session": `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`,
		"idle session":    `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`,
		"expired session": `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '2 second', absolute_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`,
		"disabled person": `UPDATE users SET state='disabled', disabled_at=clock_timestamp() WHERE id=(SELECT user_id FROM sessions WHERE id=$1)`,
	} {
		session := c.session("admin")
		c.exec(end, session.ID)
		_, err := c.service.Enrolments(t.Context(), session, "", "", c.limits)
		wantError(t, name+" list", err, deviceread.ErrForbidden)
		_, err = c.service.Enrolment(t.Context(), session, d.id.String())
		wantError(t, name+" record", err, deviceread.ErrForbidden)
		_, err = c.service.CommandHistory(t.Context(), session, d.id.String(), "", "", c.limits)
		wantError(t, name+" commands", err, deviceread.ErrForbidden)
		_, err = c.service.RebindRefusals(t.Context(), session, "", c.limits)
		wantError(t, name+" refusals", err, deviceread.ErrForbidden)
	}
}

// Source: issue #355, AC1: "An enrolment whose last command connect is later
// than its last TokenUpdate reports the connect time as lastSeenAt in the list
// and the detail".
func TestContractLastSeenIsTheLatestContact(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d := c.device(deviceSpec{})
	earlier, later := time.Now().Add(-2*time.Hour).UTC().Truncate(time.Second), time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	check := func(tokenUpdate, connect time.Time) {
		t.Helper()
		c.exec(`UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=$1`, d.id, tokenUpdate)
		c.exec(`INSERT INTO mdm_enrolment_connects (enrolment_id, last_connect_at) VALUES ($1, $2) ON CONFLICT (enrolment_id) DO UPDATE SET last_connect_at=EXCLUDED.last_connect_at`, d.id, connect)
		if got := c.summary(d).LastSeenAt; !got.Equal(later) {
			t.Errorf("listed last seen = %v, want %v", got, later)
		}
		if got := c.detail(d).Enrolment.LastSeenAt; !got.Equal(later) {
			t.Errorf("record last seen = %v, want %v", got, later)
		}
	}
	check(earlier, later)
	check(later, earlier)
	c.exec(`DELETE FROM mdm_enrolment_connects WHERE enrolment_id=$1`, d.id)
	if got := c.summary(d).LastSeenAt; !got.Equal(later) {
		t.Errorf("last seen without a connect = %v, want the TokenUpdate %v", got, later)
	}
}

// Source: issue #355, AC2 and AC3, and its slice 1: "supervised (boolean or
// null, null meaning not reported)" and bootstrapEscrow "present or absent;
// not-applicable for the two user-enrollment types".
func TestContractEnrolmentSummaryFacts(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	unreported := c.summary(c.device(deviceSpec{serial: "MACSERIAL"}))
	if unreported.EnrolmentType != "device" || unreported.ADE || unreported.BootstrapEscrow != deviceread.BootstrapEscrowAbsent {
		t.Errorf("plain Mac = %+v", unreported)
	}
	wantNull(t, "supervision never reported", unreported.Supervised)
	wantValue(t, "platform", unreported.Platform, "macos")
	wantValue(t, "model family", unreported.ModelFamily, "Mac")
	wantValue(t, "OS version", unreported.OSVersion, "27.0")
	wantValue(t, "serial number", unreported.SerialNumber, "MACSERIAL")

	automated := c.device(deviceSpec{supervised: true, ade: true})
	c.exec(`INSERT INTO mdm_device_escrow (id, device_channel_id, token_kind, dek_generation, aad_version, nonce, ciphertext, tag) VALUES (gen_random_uuid(), $1, 'unlock', 1, 1, decode(repeat('00',12),'hex'), 'x', decode(repeat('00',16),'hex'))`, automated.channel)
	if got := c.summary(automated).BootstrapEscrow; got != deviceread.BootstrapEscrowAbsent {
		t.Errorf("escrow with only an unlock token = %q, want absent", got)
	}
	c.exec(`INSERT INTO mdm_device_escrow (id, device_channel_id, token_kind, dek_generation, aad_version, nonce, ciphertext, tag) VALUES (gen_random_uuid(), $1, 'bootstrap', 1, 1, decode(repeat('00',12),'hex'), 'x', decode(repeat('00',16),'hex'))`, automated.channel)
	got := c.summary(automated)
	if !got.ADE || got.BootstrapEscrow != deviceread.BootstrapEscrowPresent {
		t.Errorf("automated Mac = %+v", got)
	}
	wantValue(t, "supervised", got.Supervised, true)
	wantValue(t, "not supervised", c.summary(c.device(deviceSpec{supervised: false})).Supervised, false)

	// docs/design/account-driven-enrolment.md: a User Enrollment never reports
	// a serial number.
	// The published API schema allows "not-applicable" as a correlation.
	// Unconfirmed: that it is the word for a User Enrollment.
	personal := c.device(deviceSpec{platform: "ios", family: "iPhone", os: "iOS", kind: "user-enrollment-device", supervised: false})
	summary := c.summary(personal)
	if summary.BootstrapEscrow != deviceread.BootstrapEscrowNotApplicable || summary.EnrolmentType != "user-enrollment-device" {
		t.Errorf("User Enrollment = %+v", summary)
	}
	wantNull(t, "User Enrollment serial", summary.SerialNumber)
	created := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	c.exec("UPDATE mdm_enrolments SET created_at=$2 WHERE id=$1", personal.id, created)
	for source, got := range map[string]deviceread.EnrolmentSummary{"list": c.summary(personal), "record": c.detail(personal).Enrolment} {
		if !got.CreatedAt.Equal(created) || got.Correlation != "not-applicable" {
			t.Errorf("%s = created %v, correlation %q, want %v and not-applicable", source, got.CreatedAt, got.Correlation, created)
		}
	}
	for name, d := range map[string]device{"automated Mac": automated, "User Enrollment": personal} {
		listed, record := c.summary(d), c.detail(d).Enrolment
		listed.InventorySearch, listed.Inactivity = nil, nil
		if !reflect.DeepEqual(listed, record) {
			t.Errorf("%s: list %+v and record %+v differ", name, listed, record)
		}
	}
	if !c.detail(personal).PersonallyOwned || c.detail(automated).PersonallyOwned {
		t.Error("only the User Enrollment is personally owned")
	}
}

// Source: issue #355, AC5 and AC7: "The enrolment summary reports
// contactAfterAcceptance true only when a committed contact is later than the
// stored acceptance".
func TestContractPushObservations(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	d := c.device(deviceSpec{})
	none := c.summary(d).APNS
	wantNull(t, "outcome before a push", none.LastOutcome)
	wantNull(t, "outcome time before a push", none.LastOutcomeAt)
	wantNull(t, "contact before a push", none.ContactAfterAcceptance)

	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	observe := func(outcome string, reason any, seen time.Time) deviceread.EnrolmentAPNS {
		t.Helper()
		c.exec(`UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=$1`, d.id, seen)
		c.exec(`INSERT INTO mdm_push_observations (enrolment_id, outcome, reason_class, observed_at) VALUES ($1, $2, $3, $4) ON CONFLICT (enrolment_id) DO UPDATE SET outcome=EXCLUDED.outcome, reason_class=EXCLUDED.reason_class`, d.id, outcome, reason, at)
		got := c.summary(d).APNS
		wantValue(t, "outcome", got.LastOutcome, outcome)
		if got.LastOutcomeAt == nil || !got.LastOutcomeAt.Equal(at) {
			t.Errorf("outcome time = %v, want %v", got.LastOutcomeAt, at)
		}
		return got
	}
	wantValue(t, "contact before acceptance", observe("accepted", nil, at.Add(-time.Second)).ContactAfterAcceptance, false)
	wantValue(t, "contact at acceptance", observe("accepted", nil, at).ContactAfterAcceptance, false)
	wantValue(t, "contact after acceptance", observe("accepted", nil, at.Add(time.Second)).ContactAfterAcceptance, true)
	wantNull(t, "contact after a rejection", observe("rejected", "token_dead", at.Add(time.Second)).ContactAfterAcceptance)
	wantNull(t, "contact after a certificate alarm", observe("certificate_alarm", nil, at.Add(time.Second)).ContactAfterAcceptance)
}

// Source: docs/api/reference/mdm-enrolments.md,
// GET /api/v1/mdm/enrolments/{enrolmentId}: "Exact enrolment UUID, never serial
// matching" and "Disabled/retired enrolments remain readable with actions
// disabled".
func TestContractEnrolmentRecordLookup(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	c.service.WithEnrolmentRuntime(true, true).WithDestructiveRuntime(true).WithSettingsCommandsRuntime(true).WithLostModeRuntime(true)
	active, disabled, retired := c.device(deviceSpec{serial: "MACSERIAL", supervised: true}), c.device(deviceSpec{supervised: true}), c.device(deviceSpec{supervised: true})
	c.disable(disabled)
	c.retire(retired)

	available := func(d device) (count int) {
		t.Helper()
		detail := c.detail(d)
		if detail.Enrolment.EnrolmentID != d.id.String() {
			t.Errorf("record = %s, want %s", detail.Enrolment.EnrolmentID, d.id)
		}
		if len(detail.Actions) == 0 {
			t.Error("the record lists no actions")
		}
		actions := slices.Clone(detail.Actions)
		if detail.SettingsCommands != nil {
			actions = append(actions, detail.SettingsCommands.Actions...)
		}
		for _, action := range actions {
			if action.Available {
				count++
			} else if action.Reason == nil || *action.Reason == "" {
				t.Errorf("%s is unavailable without a reason", action.Action)
			}
		}
		return count
	}
	if available(active) == 0 {
		t.Error("an active enrolment has no available action")
	}
	for name, d := range map[string]device{"disabled": disabled, "retired": retired} {
		if got := available(d); got != 0 {
			t.Errorf("%s enrolment has %d available actions", name, got)
		}
	}
	_, err := c.service.Enrolment(t.Context(), c.owner, uuid.NewString())
	wantError(t, "unknown enrolment", err, deviceread.ErrNotFound)
	_, err = c.service.Enrolment(t.Context(), c.owner, "MACSERIAL")
	wantError(t, "serial number", err, deviceread.ErrInvalidInput)
}
