package checkin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// BMC-0341: a renewal of the instance ADE token from the same ADE server and
// organisation (AccountDetail org_id) keeps mdm_enrolments.ade on active
// bridges, whichever admin downloaded it; a token from another server or
// organisation still clears it (TestADECredentialVersionChangeClearsEligibility).

// adeFixtureAccount is the provider's AccountDetail; an empty Org omits org_id.
type adeFixtureAccount struct{ Server, Name, Admin, Org string }

// ownedAccount is the account seedOwnedADEAssignment imports.
var ownedAccount = adeFixtureAccount{"owned-server", "fixture", "fixture", "owned-org"}

// otherAccount is the owned server under another organisation: an import from
// it still clears, which the lock-order tests need for their clearing write.
var (
	otherAccount        = adeFixtureConfig(adeFixtureAccount{"owned-server", "fixture", "fixture", "other-org"})
	otherAccountOptions = ade.ImportOptions{}
)

// adeFixtureConfig answers the import's provider exchange as account.
func adeFixtureConfig(account adeFixtureAccount) ade.ClientConfig {
	fields := map[string]string{"server_uuid": account.Server, "server_name": account.Name, "admin_id": account.Admin}
	if account.Org != "" {
		fields["org_id"] = account.Org
	}
	detail, err := json.Marshal(fields)
	wire := ownedProviderWire(func(r *http.Request) (*http.Response, error) {
		if err != nil {
			return nil, fmt.Errorf("fixture account: %w", err)
		}
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" {
			return nil, errors.New("fixture egress refused")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic-session"}`
		case "/account":
			body = string(detail)
		default:
			return nil, fmt.Errorf("unexpected fixture request: %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return ade.ClientConfig{UserAgent: "BrewMDM owned checkin fixture", Transport: wire}
}

type adeTokenFacts struct{ Version, Server, Admin, Org string }

func adeTokenRow(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) adeTokenFacts {
	t.Helper()
	var row adeTokenFacts
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT secret_version_locator,server_uuid,account_hint,COALESCE(org_id,'') FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&row.Version, &row.Server, &row.Admin, &row.Org); err != nil {
		t.Fatal(err)
	}
	return row
}

// requireADE checks the bit on the bridge's enrolment, and that no bridge
// transition or new Authenticate happened.
func requireADE(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, id uuid.UUID, generation uuid.UUID, want bool, step string) {
	t.Helper()
	if _, bit := readADEBit(ctx, t, graph); bit != want || readTargetADE(ctx, t, graph, id) != want {
		t.Fatalf("%s: ade=%v, want %v", step, bit, want)
	}
	if adeBridgeState(ctx, t, graph) != "active" || adeGeneration(ctx, t, graph) != generation {
		t.Fatalf("%s changed the bridge or the authentication generation", step)
	}
}

func TestADESameAccountRenewalKeepsEligibility(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, seeded, id := activeADEBridge(ctx, t)
	generation := adeGeneration(ctx, t, graph)
	requireKept := func(step string) { t.Helper(); requireADE(ctx, t, graph, id, generation, true, step) }
	// Two renewals in a row: the second one's predecessor version is not the
	// version the bridge was admitted under, so a comparison with the prior
	// row's version would still clear here. The second is downloaded by
	// another admin of the same organisation (a new admin_id, which needs no
	// owner acknowledgment under the same server and org_id) and renames the
	// server, which Apple allows without changing its UUID.
	versions := map[string]bool{seeded.coordinates.Version: true}
	for i, renewal := range []struct {
		account adeFixtureAccount
		options ade.ImportOptions
	}{
		{ownedAccount, ade.ImportOptions{}},
		{adeFixtureAccount{"owned-server", "fixture renamed", "other-admin", "owned-org"}, ade.ImportOptions{}},
	} {
		version := seeded.reimportAs(ctx, t, renewal.account, renewal.options)
		if row := adeTokenRow(ctx, t, graph); row.Version != version || versions[version] || row.Server != "owned-server" || row.Admin != renewal.account.Admin || row.Org != "owned-org" {
			t.Fatalf("renewal %d precondition: token row %+v", i+1, row)
		}
		versions[version] = true
		requireKept(fmt.Sprintf("same-organisation renewal %d", i+1))
	}
	// The first sync under the renewed credential is a fresh full fetch; the
	// device is still assigned, so its deferred check keeps the bit.
	renewed := *seeded
	renewed.binding.CredentialVersion = adeTokenRow(ctx, t, graph).Version
	renewed.sync(ctx, t, true, []ade.Device{adeDevice("SERIAL", "owned-profile", "assigned", "", time.Time{})})
	requireKept("the first sync under the renewed credential")
	// The active bridge's next check-ins: an Authenticate retry with the
	// current signer and a TokenUpdate (the activation route) both succeed
	// against the active bridge without a stale-credential refusal.
	requireSignedStatus(ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
	requireKept("an Authenticate retry after renewal")
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "after-renewal"), 200)
	requireKept("a TokenUpdate after renewal")
	// The handler degrades a refused TokenUpdate to an empty 200, so require
	// its write: a refusal rolls the push magic back.
	var magic string
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT push_magic FROM mdm_enrolments WHERE id=$1`, id).Scan(&magic); err != nil || magic != "after-renewal" {
		t.Fatal("the TokenUpdate after renewal was refused", magic, err)
	}
	// A later change of organisation still clears a bit kept across renewals.
	seeded.reimportAs(ctx, t, adeFixtureAccount{"owned-server", "fixture renamed", "other-admin", "other-org"}, ade.ImportOptions{})
	requireADE(ctx, t, graph, id, generation, false, "an organisation change after renewals")
}

// Review M2: org_id is the renewal key, so the application role's column
// UPDATE on it must not be able to stage a renewal. A raw change of org_id
// alone fires the credential trigger and clears; a row whose org_id is NULL
// (written before 066, or by a provider response without org_id) is never a
// renewal, so the next import from the same organisation clears too.
func TestADERenewalKeyCannotBeStaged(t *testing.T) {
	t.Parallel()
	t.Run("raw-org-update", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph, seeded, id := activeADEBridge(ctx, t)
		generation := adeGeneration(ctx, t, graph)
		if _, err := graph.f.h.ApplicationPool().Exec(ctx, `UPDATE mdm_instance_credentials SET org_id='other-org' WHERE credential_kind='ade-token'`); err != nil {
			t.Fatal("application UPDATE of org_id", err)
		}
		requireADE(ctx, t, graph, id, generation, false, "a raw org_id update")
		// The staged organisation does not make a later import a renewal
		// either; the bit is already gone and stays gone.
		seeded.reimportAs(ctx, t, adeFixtureAccount{"owned-server", "fixture", "fixture", "other-org"}, ade.ImportOptions{})
		requireADE(ctx, t, graph, id, generation, false, "an import after a staged org_id")
	})
	t.Run("missing-org-fails-closed", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph, seeded, id := activeADEBridge(ctx, t)
		generation := adeGeneration(ctx, t, graph)
		nullTokenOrg(ctx, t, graph)
		requireADE(ctx, t, graph, id, generation, true, "precondition: a pre-066 row")
		// Another admin of the same organisation still needs the owner's
		// acknowledgment over a row without org_id.
		other := adeFixtureAccount{"owned-server", "fixture", "other-admin", "owned-org"}
		requireAcknowledgment(ctx, t, seeded, other)
		seeded.reimportAs(ctx, t, other, ade.ImportOptions{AcknowledgeAccountHintChange: true})
		requireADE(ctx, t, graph, id, generation, false, "an import over a row without org_id")
	})
	// Review m2: NULL on both sides is not the same organisation. A pre-066
	// row followed by a response without org_id from the same admin clears.
	t.Run("null-to-null", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph, seeded, id := activeADEBridge(ctx, t)
		generation := adeGeneration(ctx, t, graph)
		nullTokenOrg(ctx, t, graph)
		requireADE(ctx, t, graph, id, generation, true, "precondition: a pre-066 row")
		seeded.reimportAs(ctx, t, adeFixtureAccount{"owned-server", "fixture", "fixture", ""}, ade.ImportOptions{})
		if row := adeTokenRow(ctx, t, graph); row.Org != "" {
			t.Fatalf("an account without org_id stored org %q", row.Org)
		}
		requireADE(ctx, t, graph, id, generation, false, "a NULL-to-NULL org_id import")
	})
	t.Run("provider-without-org", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph, seeded, id := activeADEBridge(ctx, t)
		generation := adeGeneration(ctx, t, graph)
		// A response without org_id under another admin still needs the
		// acknowledgment; with it, the import stores no org and clears.
		other := adeFixtureAccount{"owned-server", "fixture", "other-admin", ""}
		requireAcknowledgment(ctx, t, seeded, other)
		seeded.reimportAs(ctx, t, other, ade.ImportOptions{AcknowledgeAccountHintChange: true})
		if row := adeTokenRow(ctx, t, graph); row.Org != "" {
			t.Fatalf("an account without org_id stored org %q", row.Org)
		}
		requireADE(ctx, t, graph, id, generation, false, "an import whose provider omits org_id")
	})
}

// nullTokenOrg reproduces a token row written before 066, which has no
// org_id, without the trigger, which would otherwise clear on that change.
func nullTokenOrg(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
	t.Helper()
	owner := graph.f.h.MigrationPool()
	for _, statement := range []string{
		`ALTER TABLE mdm_instance_credentials DISABLE TRIGGER mdm_ade_eligibility_credential_change`,
		`UPDATE mdm_instance_credentials SET org_id=NULL WHERE credential_kind='ade-token'`,
		`ALTER TABLE mdm_instance_credentials ENABLE TRIGGER mdm_ade_eligibility_credential_change`,
	} {
		if _, err := owner.Exec(ctx, statement); err != nil {
			t.Fatal(statement, err)
		}
	}
}

// requireAcknowledgment proves an import as account without the owner's
// account-hint acknowledgment is refused and changes nothing.
func requireAcknowledgment(ctx context.Context, t *testing.T, seeded *ownedADEAssignment, account adeFixtureAccount) {
	t.Helper()
	if _, err := seeded.tryReimportWith(ctx, adeFixtureConfig(account), ade.ImportOptions{}); !errors.Is(err, ade.ErrAccountHintChanged) {
		t.Fatalf("import as %+v without acknowledgment: %v, want ErrAccountHintChanged", account, err)
	}
}

// The account-hint acknowledgment is dropped only for the same server_uuid and
// the same non-empty org_id: together they show that the token still belongs to
// the same organisation.
func TestADEImportAcknowledgmentFollowsOrganisation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, seeded, _ := activeADEBridge(ctx, t)
	// Another organisation under another admin still needs it.
	requireAcknowledgment(ctx, t, seeded, adeFixtureAccount{"owned-server", "fixture", "other-admin", "other-org"})
	// Another admin of the same organisation imports without it.
	version := seeded.reimportAs(ctx, t, adeFixtureAccount{"owned-server", "fixture", "other-admin", "owned-org"}, ade.ImportOptions{})
	if row := adeTokenRow(ctx, t, graph); row.Version != version || row.Admin != "other-admin" || row.Org != "owned-org" {
		t.Fatalf("same-organisation import without acknowledgment did not install: %+v", row)
	}
}

// Migration 066 clears, once, an active bridge's bit whose provenance does not
// match the current token row: the state a token write left before fragment
// 1034's clear existed. That write is reproduced by disabling the trigger.
func TestADEEligibilityRenewalMigrationReconcilesEarlierTokenWrites(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	var step []byte
	for _, s := range source.Steps {
		if s.ID == "066" {
			step = s.SQL
		}
	}
	// The step's last statement is the one-off reconciliation; the rest
	// (the column, the grant, the function and trigger swap) runs once.
	start := bytes.LastIndex(step, []byte("\nUPDATE mdm_enrolments enrolment SET ade=false"))
	if start < 0 {
		t.Fatal("migration 066 or its reconciliation is absent")
	}
	reconcile := step[start:]
	for _, tc := range []struct {
		name    string
		replace bool
		keep    bool
	}{{"stale-provenance", true, false}, {"current-provenance", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			owner := graph.f.h.MigrationPool()
			if tc.replace {
				if _, err := owner.Exec(ctx, `ALTER TABLE mdm_instance_credentials DISABLE TRIGGER mdm_ade_eligibility_credential_change`); err != nil {
					t.Fatal(err)
				}
				seeded.reimportAs(ctx, t, adeFixtureAccount{"owned-server", "fixture", "fixture", "other-org"}, ade.ImportOptions{})
				if _, err := owner.Exec(ctx, `ALTER TABLE mdm_instance_credentials ENABLE TRIGGER mdm_ade_eligibility_credential_change`); err != nil {
					t.Fatal(err)
				}
				if _, bit := readADEBit(ctx, t, graph); !bit {
					t.Fatal("precondition: a token write without the clear must leave ade=true")
				}
			}
			if _, err := owner.Exec(ctx, string(reconcile)); err != nil {
				t.Fatal("re-run the migration 066 reconciliation", err)
			}
			if _, bit := readADEBit(ctx, t, graph); bit != tc.keep || readTargetADE(ctx, t, graph, id) != tc.keep {
				t.Fatalf("after migration 066 ade=%v, want %v", bit, tc.keep)
			}
		})
	}
}
