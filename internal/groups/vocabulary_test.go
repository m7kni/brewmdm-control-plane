package groups

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Every fact a rule can read names the authority that reads it outside a rule. A
// new fact without one fails here, and is refused at run time until it has it.
func TestEveryFactNamesItsReadAuthority(t *testing.T) {
	t.Parallel()
	static := map[string]bool{}
	facts := []string{CustomAttributeFactPrefix + attributeID}
	for _, option := range PredicateOptions() {
		static[option.Fact] = true
		facts = append(facts, option.Fact)
	}
	for _, fact := range facts {
		if _, ok := factReadCapability(fact); !ok {
			t.Errorf("%s has no read capability", fact)
		}
	}
	for fact := range factReadCapabilities {
		if !static[fact] {
			t.Errorf("%s has a read capability and is in no vocabulary", fact)
		}
	}
	if _, ok := factReadCapability("unlisted"); ok {
		t.Error("an unknown fact is readable")
	}
}

// A device correlation changes the MDM facts of an endpoint and which enrolments
// are members of their own.
func TestACorrelationChangesTheFactsItCarries(t *testing.T) {
	t.Parallel()
	f, service, session := startInventory(t)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Studio Mac")
	f.deviceFacts(endpoint, "C02TEST", 42_500_000_000, 494_380_000_000)
	f.inventoryWithCask(endpoint)
	enrolment := f.correlatedEnrolment(endpoint)
	f.deviceInformation(enrolment, map[string]string{"DeviceName": `"Studio Mac"`, "AvailableDeviceCapacity": `12.5`, "DeviceCapacity": `128`})
	f.posture(enrolment, "compliant", map[string]string{"firewall": "compliant"})
	f.exec(`UPDATE mdm_devices SET serial_number='C02TEST',platform='macos'`)
	id := uuid.MustParse(endpoint)
	type outcome struct {
		endpoint Verdict
		decided  bool
	}
	rules := map[string]Rule{}
	for _, option := range PredicateOptions() {
		// Without a provider every evaluation of external_group is held, and the
		// ddm.* facts are not seeded here.
		if option.Fact != "external_group" && !strings.HasPrefix(option.Fact, "ddm.") {
			rules[option.Fact] = sampleRule(t, option)
		}
	}
	source, err := service.Create(f.ctx, CreateInput{UserID: session.UserID, SessionID: session.ID, Name: "Correlation source",
		EndpointIDs: []string{endpoint}, IdempotencyDigest: testDigest("correlation-source"), RequestFingerprint: testDigest("correlation-source-request")})
	if err != nil {
		t.Fatal(err)
	}
	rules[deviceGroupFact] = predicateRule(deviceGroupFact, "present", source.Group.ID)
	// One clock for both reads, so time alone changes nothing.
	var now time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]outcome {
		t.Helper()
		tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		// Compiling the fleet query on unanalysed tables costs most of a second.
		if _, err := tx.Exec(f.ctx, `SET LOCAL jit=off`); err != nil {
			t.Fatal(err)
		}
		outcomes := map[string]outcome{}
		for fact, rule := range rules {
			if OrdinaryRuleOnly(rule) {
				// Probe ordinary evaluation where these inputs are supported.
				// Live selector previews intentionally cannot read them.
				rosters, err := groupRosters(f.ctx, tx, rule)
				if err != nil {
					t.Fatal(err)
				}
				directory, err := readAssignedDirectory(f.ctx, tx, directoryPredicates(rule), nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				opts := verdictReadOptions{groupRosters: rosters, directory: directory}
				endpoints, ready, err := service.matchingEndpointVerdicts(f.ctx, tx, rule, now, opts)
				if err != nil || !ready {
					t.Fatalf("device group endpoints ready=%v err=%v", ready, err)
				}
				agentless, ready, err := service.matchingAgentlessVerdicts(f.ctx, tx, rule, now, opts)
				if err != nil || !ready {
					t.Fatalf("device group enrolments ready=%v err=%v", ready, err)
				}
				outcomes[fact] = outcome{endpoints[id], agentless[enrolment] == VerdictTrue || agentless[enrolment] == VerdictFalse}
				continue
			}
			endpoints, ready, err := PreviewVerdictsTx(f.ctx, tx, rule, now)
			if err != nil || !ready {
				t.Fatalf("ready=%v err=%v", ready, err)
			}
			agentless, ready, err := PreviewAgentlessVerdictsTx(f.ctx, tx, rule, now)
			if err != nil || !ready {
				t.Fatalf("ready=%v err=%v", ready, err)
			}
			// A decided rule, or its negation, makes the enrolment a member.
			outcomes[fact] = outcome{endpoints[id], agentless[enrolment] == VerdictTrue || agentless[enrolment] == VerdictFalse}
		}
		return outcomes
	}
	bound := read()
	f.exec(`UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none'`)
	unbound := read()
	for _, fact := range []string{"posture_verdict", "posture_rule", "device_name", "serial_number", "storage_free_gb", deviceGroupFact} {
		if bound[fact] == unbound[fact] {
			t.Errorf("removing the correlation did not change %s", fact)
		}
	}
}
