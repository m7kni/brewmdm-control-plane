package groups

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func startInventory(t *testing.T) (inventoryFixture, *Service, auth.Session) {
	t.Helper()
	h := startGroupSchema(t)
	session := seedGroupSession(t.Context(), t, h, "owner")
	return inventoryFixture{ctx: t.Context(), t: t, h: h, owner: session.UserID}, newGroupService(h), session
}

func not(rule Rule) Rule { return Rule{Not: &rule} }

func (f inventoryFixture) wantCounts(service *Service, session auth.Session, name string, rule Rule, want PreviewCounts) {
	f.t.Helper()
	preview, err := service.Preview(f.ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: rule})
	if err != nil {
		f.t.Fatalf("%s: %v", name, err)
	}
	if preview.Counts != want {
		f.t.Errorf("%s counts = %+v, want %+v", name, preview.Counts, want)
	}
}

func (f inventoryFixture) observation(endpoint string) string {
	f.t.Helper()
	var observation string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1`, endpoint).Scan(&observation); err != nil {
		f.t.Fatal(err)
	}
	return observation
}

func (f inventoryFixture) pkg(endpoint, kind, token, facts string) {
	f.t.Helper()
	f.exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,$2,'',$3,$4,clock_timestamp(),$5::jsonb)`, endpoint, kind, token, f.observation(endpoint), facts)
}

func (f inventoryFixture) refresh(completedAgo time.Duration) string {
	f.t.Helper()
	id := uuid.NewString()
	f.exec(`INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) SELECT $1,'osv','available',at,at,at FROM (SELECT clock_timestamp()-$2::interval AS at) AS stamp`, id, completedAgo.String())
	return id
}

func (f inventoryFixture) assessed(refresh, endpoint, token, version, state string) {
	f.t.Helper()
	if state == "unmapped" {
		f.exec(`INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state) VALUES ($1,$2,$3,'cask','',$4,$5,$6)`, refresh, endpoint, f.observation(endpoint), token, version, state)
		return
	}
	f.exec(`INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES ($1,$2,$3,'cask','',$4,$5,$6,'test',$4,'curated','fixture','1')`, refresh, endpoint, f.observation(endpoint), token, version, state)
}

const caskAt133 = `{"installedVersion":"133.0","pinned":false,"pinnedVersion":null,"autoUpdates":true,"outdated":false,"currentVersion":null}`

// A cask's installed version is facts.installedVersion, which is not where a
// formula's is. A rule must read it there, and a cask whose version was not
// reported is at no known version: neither at X nor not at X.
func TestCaskVersionsAreReadFromTheStoredCaskFacts(t *testing.T) {
	t.Parallel()
	f, service, session := startInventory(t)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
	seedDynamicInventory(f.ctx, t, f.h, endpoint, "8.1.0")
	f.pkg(endpoint, "cask", "firefox", caskAt133)
	f.pkg(endpoint, "cask", "unversioned", `{"installedVersion":""}`)
	f.pkg(endpoint, "cask", "shapeless", `{}`)
	// One token can name both a formula and a cask.
	f.pkg(endpoint, "formula", "docker", `{"installed":[{"version":"27.0"}]}`)
	f.pkg(endpoint, "cask", "docker", `{"installedVersion":"4.30"}`)
	matching, notMatching, unknown := PreviewCounts{Matching: 1}, PreviewCounts{NotMatching: 1}, PreviewCounts{Unknown: 1}
	for _, fact := range []string{"installed_cask", "installed_package"} {
		for _, test := range []struct {
			name string
			rule Rule
			want PreviewCounts
		}{
			{"at its version", predicateRule(fact, "version_equals", "133.0", "firefox"), matching},
			{"at another version", predicateRule(fact, "version_equals", "134.0", "firefox"), notMatching},
			{"not at its version", predicateRule(fact, "version_not_equals", "133.0", "firefox"), notMatching},
			{"not at another version", predicateRule(fact, "version_not_equals", "134.0", "firefox"), matching},
			{"negated at its version", not(predicateRule(fact, "version_equals", "133.0", "firefox")), notMatching},
			{"present", predicateRule(fact, "present", "firefox"), matching},
			{"absent", predicateRule(fact, "absent", "firefox"), notMatching},
			{"unversioned is present", predicateRule(fact, "present", "unversioned"), matching},
			{"unversioned at X", predicateRule(fact, "version_equals", "1", "unversioned"), unknown},
			{"unversioned not at X", predicateRule(fact, "version_not_equals", "1", "unversioned"), unknown},
			{"negated unversioned at X", not(predicateRule(fact, "version_equals", "1", "unversioned")), unknown},
			{"shapeless not at X", predicateRule(fact, "version_not_equals", "1", "shapeless"), unknown},
			{"cask of a shared token", predicateRule(fact, "version_equals", "4.30", "docker"), matching},
		} {
			f.wantCounts(service, session, fact+" "+test.name, test.rule, test.want)
		}
	}
	f.wantCounts(service, session, "formula of a shared token", predicateRule("installed_package", "version_equals", "27.0", "docker"), matching)
	f.wantCounts(service, session, "a formula is not a cask", predicateRule("installed_cask", "version_equals", "27.0", "docker"), notMatching)
}

// Only a current refresh that assessed every installed package proves that no
// finding is open, and an assessment without a finding is not a finding.
func TestOpenVulnerabilityNeedsACurrentAndCompleteRefresh(t *testing.T) {
	t.Parallel()
	matching, notMatching, unknown := PreviewCounts{Matching: 1}, PreviewCounts{NotMatching: 1}, PreviewCounts{Unknown: 1}
	for _, test := range []struct {
		name            string
		seed            func(inventoryFixture, string)
		present, absent PreviewCounts
	}{
		{"assessed with no finding", func(f inventoryFixture, endpoint string) {
			f.pkg(endpoint, "cask", "firefox", caskAt133)
			f.assessed(f.refresh(0), endpoint, "firefox", "133.0", "zero-findings")
		}, notMatching, matching},
		{"unmapped only", func(f inventoryFixture, endpoint string) {
			f.pkg(endpoint, "cask", "firefox", caskAt133)
			f.assessed(f.refresh(0), endpoint, "firefox", "133.0", "unmapped")
		}, unknown, unknown},
		{"one unmapped beside one assessed", func(f inventoryFixture, endpoint string) {
			f.pkg(endpoint, "cask", "firefox", caskAt133)
			f.pkg(endpoint, "cask", "homegrown", caskAt133)
			refresh := f.refresh(0)
			f.assessed(refresh, endpoint, "firefox", "133.0", "zero-findings")
			f.assessed(refresh, endpoint, "homegrown", "133.0", "unmapped")
		}, unknown, unknown},
		{"a package the refresh never assessed", func(f inventoryFixture, endpoint string) {
			f.pkg(endpoint, "cask", "firefox", caskAt133)
			f.pkg(endpoint, "cask", "unversioned", `{"installedVersion":""}`)
			f.assessed(f.refresh(0), endpoint, "firefox", "133.0", "zero-findings")
		}, unknown, unknown},
		{"a refresh past the catalogue age", func(f inventoryFixture, endpoint string) {
			f.pkg(endpoint, "cask", "firefox", caskAt133)
			f.assessed(f.refresh(73*time.Hour), endpoint, "firefox", "133.0", "zero-findings")
		}, unknown, unknown},
		{"a refresh within the catalogue age", func(f inventoryFixture, endpoint string) {
			f.pkg(endpoint, "cask", "firefox", caskAt133)
			f.assessed(f.refresh(71*time.Hour), endpoint, "firefox", "133.0", "zero-findings")
		}, notMatching, matching},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, service, session := startInventory(t)
			endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
			seedDynamicInventory(f.ctx, t, f.h, endpoint, "")
			test.seed(f, endpoint)
			f.wantCounts(service, session, "present any", predicateRule("open_vulnerability", "present", "any"), test.present)
			f.wantCounts(service, session, "absent any", predicateRule("open_vulnerability", "absent", "any"), test.absent)
		})
	}
}

// A verdict decides a rule only while the sweep keeps it current and only for
// the enrolment it was evaluated for.
func TestPostureDecidesOnlyWhileCurrentAndForItsGeneration(t *testing.T) {
	t.Parallel()
	matching, unknown := PreviewCounts{Matching: 1}, PreviewCounts{Unknown: 1}
	for _, test := range []struct {
		name, change string
		want         PreviewCounts
	}{
		{"current", "", matching},
		{"a day-old evaluation", `UPDATE posture_verdict_states SET evaluated_at=clock_timestamp()-interval '25 hours'`, unknown},
		{"never renewed by a sweep", `UPDATE posture_verdict_states SET evaluated_at=NULL`, unknown},
		{"no recorded generation", `UPDATE posture_verdict_states SET authentication_generation=NULL`, unknown},
		{"re-enrolled since", `UPDATE mdm_devices SET authentication_generation=gen_random_uuid()`, unknown},
		// An evaluation error is a missing reading, not a verdict.
		{"inputs unreadable", `UPDATE posture_verdict_states SET state='evaluation-error',decisive_state=NULL`, unknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, service, session := startInventory(t)
			endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
			f.posture(f.correlatedEnrolment(endpoint), "compliant", map[string]string{"firewall": "compliant"})
			phone := newAgentlessFixture(f.ctx, t, f.h).device("ios", "iPhone", "iOS")
			f.posture(phone.enrolment, "compliant", map[string]string{"firewall": "compliant"})
			if test.change != "" {
				f.exec(test.change)
			}
			both := PreviewCounts{Matching: 2 * test.want.Matching, Unknown: 2 * test.want.Unknown}
			f.wantCounts(service, session, "verdict", predicateRule("posture_verdict", "not_equals", "non-compliant"), both)
			if test.name != "inputs unreadable" { // each rule has its own result
				f.wantCounts(service, session, "rule", predicateRule("posture_rule", "equals", "compliant", "firewall"), both)
			}
		})
	}
}

// The cohort freshness bound covers the server-recorded readings too, and the
// verdict's validity ends when they stop being current.
func TestMaximumAgeBoundsPostureAndVulnerabilityReadings(t *testing.T) {
	t.Parallel()
	f, _, session := startInventory(t)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
	f.deviceFacts(endpoint, "C02TEST", 1, 2)
	seedDynamicInventory(f.ctx, t, f.h, endpoint, "")
	f.pkg(endpoint, "cask", "firefox", caskAt133)
	refresh := f.refresh(0)
	f.assessed(refresh, endpoint, "firefox", "133.0", "zero-findings")
	f.posture(f.correlatedEnrolment(endpoint), "compliant", map[string]string{"firewall": "compliant"})
	phone := newAgentlessFixture(f.ctx, t, f.h).device("ios", "iPhone", "iOS")
	f.posture(phone.enrolment, "compliant", map[string]string{"firewall": "compliant"})
	id := uuid.MustParse(endpoint)
	read := func(rule Rule, age time.Duration) (Verdict, Verdict, time.Time, time.Time) {
		t.Helper()
		tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		var now time.Time
		if err := tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		endpoints, ready, until, err := PreviewVerdictsUntilTx(f.ctx, tx, rule, now, age)
		if err != nil || !ready {
			t.Fatalf("endpoint verdicts: ready=%v err=%v", ready, err)
		}
		agentless, ready, agentlessUntil, err := PreviewAgentlessVerdictsUntilTx(f.ctx, tx, rule, now, age)
		if err != nil || !ready {
			t.Fatalf("agentless verdicts: ready=%v err=%v", ready, err)
		}
		return endpoints[id], agentless[phone.enrolment], until, agentlessUntil
	}
	stamp := func(sql string) time.Time {
		t.Helper()
		var at time.Time
		if err := f.h.ApplicationPool().QueryRow(f.ctx, sql).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	verdict := predicateRule("posture_verdict", "equals", "compliant")
	rule := predicateRule("posture_rule", "equals", "compliant", "firewall")
	clean := predicateRule("open_vulnerability", "absent", "any")
	for _, posture := range []Rule{verdict, rule} {
		f.exec(`UPDATE posture_verdict_states SET evaluated_at=clock_timestamp()-interval '30 minutes'`)
		got, agentless, until, agentlessUntil := read(posture, time.Hour)
		if got != VerdictTrue || agentless != VerdictTrue {
			t.Fatalf("%s evaluated 30 minutes ago under a one-hour bound = %s, %s", posture.Predicate.Fact, got, agentless)
		}
		oldest := stamp(`SELECT min(evaluated_at) FROM posture_verdict_states`).Add(time.Hour)
		if until.IsZero() || until.After(stamp(`SELECT max(evaluated_at) FROM posture_verdict_states`).Add(time.Hour)) || agentlessUntil.Before(oldest) || agentlessUntil.After(oldest.Add(time.Minute)) {
			t.Fatalf("%s validity ends at %s and %s; want the evaluation plus the bound, %s", posture.Predicate.Fact, until, agentlessUntil, oldest)
		}
		f.exec(`UPDATE posture_verdict_states SET evaluated_at=clock_timestamp()-interval '2 hours'`)
		if got, agentless, _, _ := read(posture, time.Hour); got != VerdictUnknown || agentless != VerdictUnknown {
			t.Fatalf("%s evaluated two hours ago under a one-hour bound = %s, %s, want unknown", posture.Predicate.Fact, got, agentless)
		}
		// A bound looser than the fact's own limit does not extend it.
		f.exec(`UPDATE posture_verdict_states SET evaluated_at=clock_timestamp()-interval '25 hours'`)
		if got, agentless, _, _ := read(posture, 7*24*time.Hour); got != VerdictUnknown || agentless != VerdictUnknown {
			t.Fatalf("%s evaluated 25 hours ago under a seven-day bound = %s, %s, want unknown", posture.Predicate.Fact, got, agentless)
		}
	}
	got, _, until, _ := read(clean, time.Hour)
	if limit := stamp(`SELECT max(completed_at) FROM advisory_refreshes`).Add(time.Hour); got != VerdictTrue || until.IsZero() || until.After(limit) {
		t.Fatalf("current refresh = %s valid until %s, want true until no later than %s", got, until, limit)
	}
	f.exec(`UPDATE advisory_refreshes SET inventory_as_of=completed_at-interval '2 hours',completed_at=completed_at-interval '2 hours'`)
	if got, _, _, _ := read(clean, time.Hour); got != VerdictUnknown {
		t.Fatalf("a two-hour-old refresh under a one-hour bound = %s, want unknown", got)
	}
}

// An absence is proved by a collection that ran after the definition was
// published. When the server accepted the report says nothing about that.
func TestCustomAttributeAbsenceNeedsACollectionAfterPublication(t *testing.T) {
	t.Parallel()
	f, service, session := startInventory(t)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f.publishAttributes(published)
	fact := CustomAttributeFactPrefix + departmentID
	f.exec(`INSERT INTO custom_attribute_reports (device_id,collected_at,accepted_at) VALUES ($1,$2,clock_timestamp())`, endpoint, published.Add(-24*time.Hour))
	f.wantCounts(service, session, "collected before publication", predicateRule(fact, "absent", ""), PreviewCounts{Unknown: 1})
	f.exec(`UPDATE custom_attribute_reports SET collected_at=$2 WHERE device_id=$1`, endpoint, published.Add(time.Minute))
	f.wantCounts(service, session, "collected after publication", predicateRule(fact, "absent", ""), PreviewCounts{Matching: 1})
}

// A device's clock may not decide a rule from the future or hold its later
// reports back.
func TestFutureCustomAttributeCollectionsNeitherMatchNorPoison(t *testing.T) {
	t.Parallel()
	f, service, session := startInventory(t)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f.publishAttributes(published)
	fact := CustomAttributeFactPrefix + departmentID
	engineering := predicateRule(fact, "equals", "engineering")
	attributes := customattribute.NewService(f.h.ApplicationPool())
	report := func(at time.Time) error {
		t.Helper()
		return attributes.Report(f.ctx, endpoint, attributeReport(t, at, protocol.CustomAttributeValueV1{DefinitionID: departmentID, ValueType: "string", Value: "Engineering"}))
	}
	if err := report(time.Now().UTC().AddDate(5, 0, 0)); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("a report collected in five years = %v, want refused", err)
	}
	f.wantCounts(service, session, "nothing stored", engineering, PreviewCounts{Unknown: 1})
	// A row from before the bound existed, or written another way.
	future := time.Now().UTC().AddDate(5, 0, 0).Truncate(time.Second)
	f.attribute(endpoint, departmentID, "string", `"Engineering"`, future)
	f.wantCounts(service, session, "a stored future value", engineering, PreviewCounts{Unknown: 1})
	f.wantCounts(service, session, "a stored future report", predicateRule(CustomAttributeFactPrefix+cyclesID, "absent", ""), PreviewCounts{Unknown: 1})
	if err := report(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	f.wantCounts(service, session, "the next correct report", engineering, PreviewCounts{Matching: 1})
	// A clock a little ahead is accepted and recorded no later than now.
	if err := report(time.Now().UTC().Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	var ahead bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT collected_at>clock_timestamp() FROM custom_attribute_reports WHERE device_id=$1`, endpoint).Scan(&ahead); err != nil || ahead {
		t.Fatalf("a report two minutes ahead is stored in the future=%v err=%v", ahead, err)
	}
	f.wantCounts(service, session, "a clock two minutes ahead", engineering, PreviewCounts{Matching: 1})
}

// No agent endpoint stands for an agentless enrolment, but only a device that
// cannot run the agent, or whose agent is known to have gone, has none.
func TestAgentPresenceIsUnknownForAnUncorrelatedMac(t *testing.T) {
	t.Parallel()
	f, service, session := startInventory(t)
	fixture := newAgentlessFixture(f.ctx, t, f.h)
	fixture.device("macos", "Mac", "macOS")
	absent, notPresent := predicateRule("agent_present", "equals", "false"), not(predicateRule("agent_present", "equals", "true"))
	f.wantCounts(service, session, "uncorrelated Mac", absent, PreviewCounts{Unknown: 1})
	f.wantCounts(service, session, "uncorrelated Mac, negated", notPresent, PreviewCounts{Unknown: 1})
	retired := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Retired Mac")
	f.correlatedEnrolment(retired)
	f.exec(`UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, retired)
	f.wantCounts(service, session, "its agent was revoked", absent, PreviewCounts{Matching: 1, Unknown: 1})
	fixture.device("ios", "iPhone", "iOS")
	f.wantCounts(service, session, "a platform with no agent", absent, PreviewCounts{Matching: 2, Unknown: 1})
}

func (f inventoryFixture) customRole(capabilities ...authz.Capability) auth.Session {
	f.t.Helper()
	session := seedGroupSession(f.ctx, f.t, f.h, "operator")
	role := uuid.New()
	tx, err := f.h.AdminPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	exec := func(sql string, args ...any) {
		f.t.Helper()
		if _, err := tx.Exec(f.ctx, sql, args...); err != nil {
			f.t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1::uuid, $1::text, 1, $2, clock_timestamp(), $2, clock_timestamp())`, role, f.owner)
	for _, capability := range capabilities {
		exec(`INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, role, capability)
	}
	exec(`UPDATE access_assignments SET role='custom', custom_role_id=$2 WHERE user_id=$1`, session.UserID, role)
	if err := tx.Commit(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	return session
}

// A rule answers questions about every device, so previewing, saving or
// evaluating one needs the read authority of each fact it asks about. Every
// fact of the vocabulary names that authority.
func TestRuleFactsNeedTheirOwnReadAuthority(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	f.publishAttributes(time.Now().UTC().Add(-time.Hour).Truncate(time.Second))
	groupsOnly := f.customRole(authz.DeviceGroupsRead, authz.DeviceGroupsManage)
	holders := map[authz.Capability]auth.Session{}
	rules := map[string]Rule{CustomAttributeFactPrefix + departmentID: predicateRule(CustomAttributeFactPrefix+departmentID, "equals", "x")}
	for _, option := range PredicateOptions() {
		rules[option.Fact] = sampleRule(t, option)
	}
	want := map[string]authz.Capability{
		"open_vulnerability": authz.VulnerabilitiesRead, "custodian": authz.FleetMetadataRead, "ring": authz.FleetRingRead,
		"asset_tag": authz.FleetMetadataRead, "department": authz.FleetMetadataRead, "location": authz.FleetMetadataRead, "notes": authz.FleetMetadataRead,
		"operator.purchase_date": authz.FleetMetadataRead, "operator.supplier": authz.FleetMetadataRead, "operator.order_number": authz.FleetMetadataRead,
		"operator.warranty_end": authz.FleetMetadataRead, "operator.lease_end": authz.FleetMetadataRead, "operator.price": authz.FleetMetadataRead,
		"operator.tags":                          authz.FleetMetadataRead,
		directoryGroupFact:                       authz.FleetMetadataRead,
		directoryDepartmentFact:                  authz.FleetMetadataRead,
		directoryTitleFact:                       authz.FleetMetadataRead,
		CustomAttributeFactPrefix + departmentID: authz.CustomAttributesRead,
	}
	created, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Oracle", IdempotencyDigest: testDigest("oracle"), RequestFingerprint: testDigest("oracle-request")})
	if err != nil {
		t.Fatal(err)
	}
	source, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Oracle reference", IdempotencyDigest: testDigest("oracle-reference"), RequestFingerprint: testDigest("oracle-reference-request")})
	if err != nil {
		t.Fatal(err)
	}
	rules[deviceGroupFact] = predicateRule(deviceGroupFact, "present", source.Group.ID)
	// A rule is saved only if the wave it names exists: the sample rule's id.
	f.exec(`INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,'Pilot',$2,clock_timestamp(),clock_timestamp())`, rules[migrationWaveFact].Predicate.Value, owner.UserID)
	// A valid role cannot hold group management without group read.
	noGroupRead := f.customRole(authz.FleetRead)
	preview := func(session auth.Session, rule Rule) error {
		_, err := service.Preview(f.ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: rule})
		return err
	}
	set := func(session auth.Session, rule Rule) error {
		return service.SetRule(f.ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: created.Group.ID, Rule: rule})
	}
	evaluate := func(session auth.Session) error {
		_, _, err := service.Evaluate(f.ctx, EvaluateInput{UserID: session.UserID, SessionID: session.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
		return err
	}
	for fact, rule := range rules {
		if fact == "external_group" {
			continue // without a provider every evaluation of it is held
		}
		capability, ok := want[fact]
		if !ok {
			capability = authz.FleetRead
		}
		denied := groupsOnly
		if fact == deviceGroupFact {
			capability, denied = authz.DeviceGroupsRead, noGroupRead
		}
		if holders[capability].ID == "" {
			if capability == authz.DeviceGroupsRead {
				holders[capability] = groupsOnly
			} else {
				holders[capability] = f.customRole(authz.DeviceGroupsRead, authz.DeviceGroupsManage, capability)
			}
		}
		// Nested, so the whole tree is read.
		nested := Rule{Any: []Rule{not(rule), not(not(rule))}}
		for name, err := range map[string]error{"preview": preview(denied, nested), "set": set(denied, nested)} {
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("%s of %s without %s = %v, want forbidden", name, fact, capability, err)
			}
		}
		if err := preview(holders[capability], nested); err != nil {
			t.Fatalf("preview of %s with %s = %v", fact, capability, err)
		}
		if err := set(holders[capability], nested); err != nil {
			t.Fatalf("set of %s with %s = %v", fact, capability, err)
		}
		if err := evaluate(denied); !errors.Is(err, ErrForbidden) {
			t.Fatalf("evaluate of a saved %s rule without %s = %v, want forbidden", fact, capability, err)
		}
		if err := evaluate(holders[capability]); err != nil {
			t.Fatalf("evaluate of %s with %s = %v", fact, capability, err)
		}
	}
	facts := func(session auth.Session) []string {
		t.Helper()
		options, err := service.RuleOptions(f.ctx, session.UserID, session.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, option := range options {
			names = append(names, option.Fact)
		}
		return names
	}
	if got := facts(groupsOnly); !slices.Equal(got, []string{deviceGroupFact}) {
		t.Fatalf("options with group read alone = %v", got)
	}
	if got := facts(holders[authz.CustomAttributesRead]); !slices.Equal(sortedStrings(got), sortedStrings([]string{deviceGroupFact, CustomAttributeFactPrefix + departmentID, CustomAttributeFactPrefix + cyclesID})) {
		t.Fatalf("options with custom-attributes.read = %v", got)
	}
	if got := facts(holders[authz.FleetRead]); !slices.Contains(got, "serial_number") || slices.Contains(got, "open_vulnerability") || slices.Contains(got, CustomAttributeFactPrefix+departmentID) {
		t.Fatalf("options with fleet.read = %v", got)
	}
	if got := facts(owner); len(got) != len(PredicateOptions())+2 {
		t.Fatalf("the Owner's options = %d, want the whole vocabulary and two attributes", len(got))
	}
	// The schedule evaluates every saved rule under no one's authority.
	if _, err := service.EvaluateScheduled(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// The device details a rule can read (#1576) are the metadata the details and
// notes routes serve under fleet.metadata.read, so a holder of fleet.read alone
// may not preview, save, evaluate or list them: a rule on notes would otherwise
// answer, device by device, what a note says.
func TestDeviceDetailFactsNeedFleetMetadataRead(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	fleetOnly := f.customRole(authz.DeviceGroupsRead, authz.DeviceGroupsManage, authz.FleetRead)
	metadata := f.customRole(authz.DeviceGroupsRead, authz.DeviceGroupsManage, authz.FleetMetadataRead)
	created, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Details", IdempotencyDigest: testDigest("details"), RequestFingerprint: testDigest("details-request")})
	if err != nil {
		t.Fatal(err)
	}
	facts := func(session auth.Session) []string {
		t.Helper()
		options, err := service.RuleOptions(f.ctx, session.UserID, session.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, option := range options {
			names = append(names, option.Fact)
		}
		return names
	}
	// Directory group membership is external device metadata. No provider is
	// configured here, so only a refusal is observable from an evaluation.
	for _, option := range PredicateOptions() {
		if option.Fact != "external_group" {
			continue
		}
		rule := sampleRule(t, option)
		for name, session := range map[string]auth.Session{"fleet.read": fleetOnly, "fleet.metadata.read": metadata} {
			wantReadable := name == "fleet.metadata.read"
			_, previewErr := service.Preview(f.ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: rule})
			setErr := service.SetRule(f.ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: created.Group.ID, Rule: rule})
			for operation, err := range map[string]error{"preview": previewErr, "set": setErr} {
				if errors.Is(err, ErrForbidden) == wantReadable {
					t.Fatalf("%s of external_group with %s = %v, want readable %t", operation, name, err, wantReadable)
				}
			}
			if slices.Contains(facts(session), option.Fact) != wantReadable {
				t.Fatalf("options with %s list external_group = %t, want %t", name, !wantReadable, wantReadable)
			}
		}
	}
	for _, fact := range []string{"notes", "asset_tag", "department", "location"} {
		var rule Rule
		for _, option := range PredicateOptions() {
			if option.Fact == fact {
				rule = sampleRule(t, option)
			}
		}
		nested := Rule{Any: []Rule{not(rule)}}
		if _, err := service.Preview(f.ctx, PreviewInput{UserID: fleetOnly.UserID, SessionID: fleetOnly.ID, Rule: nested}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("preview of %s with fleet.read = %v, want forbidden", fact, err)
		}
		if err := service.SetRule(f.ctx, SetRuleInput{UserID: fleetOnly.UserID, SessionID: fleetOnly.ID, GroupID: created.Group.ID, Rule: nested}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("set of %s with fleet.read = %v, want forbidden", fact, err)
		}
		if slices.Contains(facts(fleetOnly), fact) {
			t.Fatalf("options with fleet.read list %s", fact)
		}
		if !slices.Contains(facts(metadata), fact) {
			t.Fatalf("options with fleet.metadata.read lack %s", fact)
		}
		if _, err := service.Preview(f.ctx, PreviewInput{UserID: metadata.UserID, SessionID: metadata.ID, Rule: nested}); err != nil {
			t.Fatalf("preview of %s with fleet.metadata.read = %v", fact, err)
		}
		if err := service.SetRule(f.ctx, SetRuleInput{UserID: metadata.UserID, SessionID: metadata.ID, GroupID: created.Group.ID, Rule: nested}); err != nil {
			t.Fatalf("set of %s with fleet.metadata.read = %v", fact, err)
		}
		if _, _, err := service.Evaluate(f.ctx, EvaluateInput{UserID: fleetOnly.UserID, SessionID: fleetOnly.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("evaluate of a saved %s rule with fleet.read = %v, want forbidden", fact, err)
		}
		if _, _, err := service.Evaluate(f.ctx, EvaluateInput{UserID: metadata.UserID, SessionID: metadata.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"}); err != nil {
			t.Fatalf("evaluate of %s with fleet.metadata.read = %v", fact, err)
		}
	}
}

// sampleRule is a valid predicate for any fact of the vocabulary.
func sampleRule(t *testing.T, option PredicateOption) Rule {
	t.Helper()
	for _, operator := range option.Operators {
		for _, value := range append(choiceValues(option), "1", "0b7c1e2a-3d4f-4a5b-8c6d-7e8f9a0b1c2d", "2026-01-01") {
			for _, parameter := range []string{"", "firewall"} {
				rule := predicateRule(option.Fact, operator, value, parameter)
				if _, err := CanonicalizeRule(rule); err == nil {
					return rule
				}
			}
		}
	}
	t.Fatalf("no valid sample predicate for %q", option.Fact)
	return Rule{}
}

func choiceValues(option PredicateOption) []string {
	values := []string{}
	for _, choice := range option.Choices {
		values = append(values, choice.Value)
	}
	return values
}

func TestSuggestedLinkKeepsPostureOnEnrolment(t *testing.T) {
	t.Parallel()
	f, service, session := startInventory(t)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
	f.posture(f.correlatedEnrolment(endpoint), "compliant", map[string]string{"firewall": "compliant"})
	f.exec(`UPDATE mdm_agent_device_correlations SET status='high',confidence='high'`)
	f.wantCounts(service, session, "verdict", predicateRule("posture_verdict", "equals", "compliant"), PreviewCounts{Matching: 1, Unknown: 1})
}
