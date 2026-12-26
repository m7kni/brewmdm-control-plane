package pkgcatalogue_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
)

const authorityEnded = "credential-ended"

// Assignment writers lock the subject's account before changing the role.
const demotePackageIssuer = `UPDATE access_assignments SET role='operator' WHERE user_id=(
 SELECT u.id FROM users u JOIN api_tokens t ON t.created_by_user_id=u.id WHERE t.id=$1 FOR UPDATE OF u)`

// A package that waits for a script is deferred work. An agent's install, and a request
// an agent approved, send it only while the credential and its issuer still qualify.
func TestAgentPackageNeedsItsCredentialWhenItsScriptPasses(t *testing.T) {
	t.Parallel()
	install := func(t *testing.T, f packageScripts) auth.Session {
		agent := f.agent(t, "POST /api/v1/mdm/enrolments/{enrolmentId}/catalogue-applications", authz.OperationsCreate)
		if _, err := f.service.InstallOnMac(auth.WithAdmittedAgent(f.ctx, agent), agent, f.enrolment, f.item, uuid.MustParse(f.first.ID), "fixture-agent-install"); err != nil {
			t.Fatal(err)
		}
		return agent
	}
	approve := func(t *testing.T, f packageScripts) auth.Session {
		left := 10
		if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
			t.Fatal(err)
		}
		request, _ := f.submit(t, f.token, f.offer(t, f.group(t, f.enrolment), pkgcatalogue.ApprovalRequired), "agent-approves")
		agent := f.agent(t, "POST /api/v1/mdm/self-service/requests/{requestId}/approval", authz.OperationsCreate)
		if _, err := f.service.ApproveSelfServiceRequest(auth.WithAdmittedAgent(f.ctx, agent), agent, uuid.MustParse(request.ID)); err != nil {
			t.Fatal(err)
		}
		return agent
	}
	for _, test := range []struct {
		name  string
		ask   func(*testing.T, packageScripts) auth.Session
		lose  string
		state string
		sent  int
	}{
		{"install, revoked token", install, revokeAgent, authorityEnded, 0},
		{"install, expired token", install, expireAgent, authorityEnded, 0},
		{"install, demoted issuer", install, demotePackageIssuer, authorityEnded, 0},
		{"install, valid token", install, "", pkgcatalogue.MacRequestPackageSent, 1},
		{"approval, revoked token", approve, revokeAgent, authorityEnded, 0},
		{"approval, expired token", approve, expireAgent, authorityEnded, 0},
		{"approval, demoted issuer", approve, demotePackageIssuer, authorityEnded, 0},
		{"approval, valid token", approve, "", pkgcatalogue.MacRequestPackageSent, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
			f.reportRunner(t)
			f.observe(t)
			agent := test.ask(t, f)
			f.run(t, "pre-install", 0)
			if test.lose != "" {
				f.exec(t, test.lose, agent.AgentGrant.TokenID)
			}
			f.sweepOnce(t)
			var state string
			if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COALESCE(closed_reason,$2) FROM mdm_package_catalogue_mac_requests WHERE enrolment_id=$1`, f.enrolment, pkgcatalogue.MacRequestPackageSent).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if sent := f.deliveries(t, f.enrolment); state != test.state || sent != test.sent {
				t.Fatalf("ask = %s with %d packages sent, want %s with %d", state, sent, test.state, test.sent)
			}
		})
	}
}

// agentScriptAsks are the asks of an agent whose script needs its credential.
var agentScriptAsks = map[string]func(*testing.T, packageScripts) auth.Session{
	"install": func(t *testing.T, f packageScripts) auth.Session {
		t.Helper()
		if _, err := f.service.SetItemScripts(f.ctx, f.owner, f.item, pkgcatalogue.ItemScriptChoices{PreInstall: &pkgcatalogue.ScriptChoice{ScriptID: f.script(t, "Quit "+f.item.String(), "root"), Revision: 1}}); err != nil {
			t.Fatal(err)
		}
		f.reportRunner(t)
		agent := f.agent(t, "POST /api/v1/mdm/enrolments/{enrolmentId}/catalogue-applications", authz.OperationsCreate)
		if _, err := f.service.InstallOnMac(auth.WithAdmittedAgent(f.ctx, agent), agent, f.enrolment, f.item, uuid.MustParse(f.first.ID), "fixture-agent-script"); err != nil {
			t.Fatal(err)
		}
		return agent
	},
	"uninstall": func(t *testing.T, f packageScripts) auth.Session {
		t.Helper()
		f.attachUninstall(t, nil)
		f.observe(t, tool(f.first.TargetVersion))
		agent := f.agent(t, "POST /api/v1/mdm/package-catalogue/items/{itemId}/uninstall", authz.SoftwareManage)
		if _, err := f.service.UninstallFromMac(auth.WithAdmittedAgent(f.ctx, agent), agent, f.item, f.enrolment); err != nil {
			t.Fatal(err)
		}
		return agent
	},
}

// Nor does the Mac get a script that waits: the signer checks the credential itself,
// before the sweep ends the ask.
func TestAgentScriptNeedsItsCredentialWhenTheMacCollectsIt(t *testing.T) {
	t.Parallel()
	for name, ask := range agentScriptAsks {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			agent := ask(t, f)
			f.exec(t, revokeAgent, agent.AgentGrant.TokenID)
			if payload := f.collect(t); len(payload.Entries) != 0 {
				t.Fatalf("the Mac was given %+v", payload.Entries)
			}
			f.asks(t, authorityEnded, 0)
			if n := f.ended(t, pkgcatalogue.StepSuperseded); n != 1 {
				t.Fatalf("%d steps ended as superseded, want 1", n)
			}
		})
	}
}

// signingHook runs once a document is composed, inside the transaction that signs it.
type signingHook struct {
	fixtureSigner
	during func()
}

func (s signingHook) SignScriptWork(ctx context.Context, tx pgx.Tx, epoch int64, instance uuid.UUID, payload []byte) (string, error) {
	s.during()
	return s.fixtureSigner.SignScriptWork(ctx, tx, epoch, instance, payload)
}

// collectDuring collects the Mac's work and tries change on each id while it is signed.
// It returns the number of scripts given and of changes that had to wait.
func (f packageScripts) collectDuring(t *testing.T, change string, ids ...uuid.UUID) (given, waited int) {
	t.Helper()
	signed := false
	f.work = scriptwork.NewService(f.h.ApplicationPool(), signingHook{during: func() {
		signed = true
		for _, id := range ids {
			err := pgx.BeginFunc(f.ctx, f.h.MigrationPool(), func(tx pgx.Tx) error {
				if _, err := tx.Exec(f.ctx, `SET LOCAL lock_timeout='250ms'`); err != nil {
					return err
				}
				changed, err := tx.Exec(f.ctx, change, id)
				if err == nil && changed.RowsAffected() != 1 {
					t.Errorf("the change reached %d rows, want 1", changed.RowsAffected())
				}
				return err
			})
			var refused *pgconn.PgError
			if errors.As(err, &refused) && refused.Code == "55P03" {
				waited++
			} else if err != nil {
				t.Errorf("change during signing: %v", err)
			}
		}
	}})
	given = len(f.collect(t).Entries)
	if !signed {
		t.Fatal("nothing was signed")
	}
	return given, waited
}

// The signer holds the credential and its issuer until the script has left, so a
// revocation cannot commit between the check and the delivery.
func TestRevocationFollowsAnAgentScriptBeingSigned(t *testing.T) {
	t.Parallel()
	for name, ask := range agentScriptAsks {
		for lost, change := range map[string]string{"revoked token": revokeAgent, "demoted issuer": demotePackageIssuer} {
			t.Run(name+", "+lost, func(t *testing.T) {
				t.Parallel()
				f := newPackageScripts(t)
				token := ask(t, f).AgentGrant.TokenID
				if given, waited := f.collectDuring(t, change, token); given != 1 || waited != 1 {
					t.Fatalf("%d scripts given while %d changes waited, want 1 and 1", given, waited)
				}
				f.exec(t, change, token)
				if payload := f.collect(t); len(payload.Entries) != 0 {
					t.Fatalf("the Mac was still given %+v", payload.Entries)
				}
			})
		}
	}
}

// A revocation that has begun is not waited for: the script stays back until it is
// decided, and never leaves if it commits.
func TestRevocationUnderWayHoldsBackTheAgentScript(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{"revoked token": revokeAgent, "demoted issuer": demotePackageIssuer} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			token := agentScriptAsks["install"](t, f).AgentGrant.TokenID
			for _, step := range []struct {
				end   func(pgx.Tx) error
				after int
			}{
				{func(tx pgx.Tx) error { return tx.Rollback(f.ctx) }, 1},
				{func(tx pgx.Tx) error { return tx.Commit(f.ctx) }, 0},
			} {
				tx, err := f.h.MigrationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				if _, err := tx.Exec(f.ctx, change, token); err != nil {
					t.Fatal(err)
				}
				if payload := f.collect(t); len(payload.Entries) != 0 {
					t.Fatalf("the Mac was given %+v during the change", payload.Entries)
				}
				if err := step.end(tx); err != nil {
					t.Fatal(err)
				}
				if payload := f.collect(t); len(payload.Entries) != step.after {
					t.Fatalf("the Mac was given %+v after the change, want %d scripts", payload.Entries, step.after)
				}
			}
		})
	}
}

// One document can carry the scripts of several agents. The signer holds each
// credential, and losing one takes back its own script only.
func TestSignerHoldsEveryAgentCredentialOfADocument(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	second := f
	input := toolItem
	input.DisplayName, input.InstallerIdentifier, input.TargetBundleIdentifier = "Example Helper", "com.example.helper.pkg", "com.example.helper"
	item, _, err := f.service.CreateItem(f.ctx, f.owner, input)
	if err != nil {
		t.Fatal(err)
	}
	second.item = uuid.MustParse(item.ID)
	second.first = second.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Identifier, p.BundleID = input.InstallerIdentifier, input.TargetBundleIdentifier
	})
	one, two := agentScriptAsks["install"](t, f).AgentGrant.TokenID, agentScriptAsks["install"](t, second).AgentGrant.TokenID
	if given, waited := f.collectDuring(t, revokeAgent, one, two); given != 2 || waited != 2 {
		t.Fatalf("%d scripts given while %d revocations waited, want 2 and 2", given, waited)
	}
	f.exec(t, revokeAgent, one)
	if payload := f.collect(t); len(payload.Entries) != 1 {
		t.Fatalf("the Mac was given %+v, want the script of the other agent", payload.Entries)
	}
}

// The handoff contract requires the requester's authority to stay stable
// until commit, so a role change must wait for script release.
func TestSignerHoldsRequesterForAPersonsAsk(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.reportRunner(t)
	if _, err := f.install(t, "fixture-person-script"); err != nil {
		t.Fatal(err)
	}
	if given, waited := f.collectDuring(t, `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, uuid.MustParse(f.owner.UserID)); given != 1 || waited != 1 {
		t.Fatalf("%d scripts given while %d changes waited, want 1 and 1", given, waited)
	}
}

// Each script of a personal package needs the credential, including after install.
func TestAgentPackageThatWentGetsItsSecondScript(t *testing.T) {
	for _, revoked := range []bool{true, false} {
		t.Run(map[bool]string{true: "revoked", false: "active"}[revoked], func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
			f.reportRunner(t)
			agent := f.agent(t, "POST /api/v1/mdm/enrolments/{enrolmentId}/catalogue-applications", authz.OperationsCreate)
			if _, err := f.service.InstallOnMac(auth.WithAdmittedAgent(f.ctx, agent), agent, f.enrolment, f.item, uuid.MustParse(f.first.ID), "fixture-agent-second"); err != nil {
				t.Fatal(err)
			}
			command, _ := f.sent(t, f.enrolment)
			f.answered(t, f.enrolment, command, "Acknowledged")
			f.inventoried(t, tool(f.first.TargetVersion))
			if revoked {
				f.exec(t, revokeAgent, agent.AgentGrant.TokenID)
				if got := len(f.collect(t).Entries); got != 0 {
					t.Errorf("signed %d scripts after credential ended", got)
				}
				f.asks(t, pkgcatalogue.MacRequestCredentialEnded, 1)
				return
			}
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
			f.run(t, "post-install", 0)
			f.asks(t, pkgcatalogue.MacRequestDone, 1)
		})
	}
}
