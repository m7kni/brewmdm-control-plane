package profiles

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const releaseCapabilities = `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`

// A capability return after ProfileList was served must not let its later ACK
// remove the declaration or enqueue a withdrawal sync before the worker runs.
func TestProfileCapabilityReturnBeforeWithdrawalRelease(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"observation result", "queued sync poll"} {
		t.Run(boundary, func(t *testing.T) {
			ctx := context.Background()
			h := startProfileSchema(t)
			session := seedProfileOwner(ctx, t, h)
			enrolment := seedProfileDeliveryTarget(ctx, t, h)
			setReleaseCapabilities(t, h, enrolment, releaseCapabilities)
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
				t.Fatal(err)
			}
			store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "release-capability-profile")
			if err != nil {
				t.Fatal(err)
			}
			queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			first, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || first.Command == nil {
				t.Fatalf("initial poll=%#v err=%v", first, err)
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
				t.Fatal(err)
			}
			setReleaseCapabilities(t, h, enrolment, `{}`)
			if err := store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			probe, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("withdrawal observation=%#v err=%v", probe, err)
			}
			raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": delivery.ProfileIdentifier, "PayloadUUID": delivery.ProfileUUID, "Source": declarativeProfileSource}}})
			if err != nil {
				t.Fatal(err)
			}
			if boundary == "queued sync poll" {
				// Accept the observation without consuming the queued sync. This is
				// the result callback's real transaction, with its queue/history rows.
				withoutObserver := mdmcommand.NewPostgresQueue(h.ApplicationPool())
				if _, err := withoutObserver.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: append([]byte(nil), raw...)}); err != nil {
					t.Fatal(err)
				}
				tx, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
				if err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if err := store.ObserveCommandResult(ctx, tx, scope, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw}); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			before := releaseEffects(t, h)
			setReleaseCapabilities(t, h, enrolment, releaseCapabilities)
			result := mdmcommand.Result{Status: "Idle"}
			if boundary == "observation result" {
				result = mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw}
			}
			reply, err := queue.ReportAndNext(ctx, enrolment, result)
			if err != nil {
				t.Fatal(err)
			}
			if reply.Command != nil {
				t.Errorf("capability return served obsolete withdrawal command %s", reply.Command.RequestType)
			}
			if got := releaseEffects(t, h); !reflect.DeepEqual(got, before) {
				t.Error("capability return mutated profile state, work, manifest, or audit")
			}
			if err := store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var generation int64
			var route string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT generation,desired_route FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&generation, &route); err != nil {
				t.Fatal(err)
			}
			if generation != 3 || route != "declarative" {
				t.Fatalf("return did not create declarative generation: %d %s", generation, route)
			}
		})
	}
}

func TestProfilePredecessorReleaseRevalidatesStoredAuthority(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"unchanged authority", "unsupported target", "authority digest mismatch", "route changed"} {
		t.Run(change, func(t *testing.T) {
			ctx := context.Background()
			h := startProfileSchema(t)
			session := seedProfileOwner(ctx, t, h)
			enrolment := seedProfileDeliveryTarget(ctx, t, h)
			store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			first, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "release-predecessor-first")
			if err != nil {
				t.Fatal(err)
			}
			queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil {
				t.Fatal(err)
			}
			second, err := service.Upload(ctx, session, enrolment.String(), []byte(strings.Replace(validProfileXML(), "Example profile", "Changed profile", 1)), "release-predecessor-second")
			if err != nil {
				t.Fatal(err)
			}
			if second.CommandUUID != "" {
				t.Fatal("replacement bypassed predecessor")
			}
			probe, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err != nil || probe.Command == nil {
				t.Fatalf("predecessor probe=%#v err=%v", probe, err)
			}
			switch change {
			case "unsupported target":
				if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',model_identifier='iPhone16,2',operating_system='iOS',os_version='17.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
					t.Fatal(err)
				}
			case "authority digest mismatch":
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_intent_receipts SET authorised_profile_set_digest=$2 WHERE id=(SELECT authority_receipt_id FROM mdm_profile_assignments WHERE id=$1)`, second.AssignmentID, bytes.Repeat([]byte{0xab}, 32)); err != nil {
					t.Fatal(err)
				}
			case "route changed":
				setReleaseCapabilities(t, h, enrolment, releaseCapabilities)
				if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
					t.Fatal(err)
				}
			}
			before := releaseEffects(t, h)
			raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID}}})
			if err != nil {
				t.Fatal(err)
			}
			// ReportAndNext clears the caller's raw buffer; the later observation needs a fresh response.
			reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: append([]byte(nil), raw...)})
			if err != nil {
				t.Fatal(err)
			}
			if change == "unchanged authority" {
				if reply.Command == nil || reply.Command.RequestType != "InstallProfile" {
					t.Fatalf("valid delayed assignment did not resume: %#v", reply)
				}
				return
			}
			if reply.Command != nil {
				t.Errorf("invalid delayed assignment served %s", reply.Command.RequestType)
			}
			if got := releaseEffects(t, h); !reflect.DeepEqual(before, got) {
				t.Error("refused delayed release mutated profile state, work, manifest, or audit")
			}
			if change == "route changed" {
				if err := store.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				var blocked bool
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT blocking_predecessor_queue_id IS NOT NULL FROM mdm_profile_assignments WHERE id=$1`, second.AssignmentID).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if !blocked {
					t.Fatal("route reevaluation discarded the unresolved predecessor barrier")
				}
				observation, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
				if err != nil || observation.Command == nil || observation.Command.RequestType != "ProfileList" {
					t.Fatalf("new generation must reobserve predecessor: %#v err=%v", observation, err)
				}
				applied, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: observation.Command.UUID, Raw: raw})
				if err != nil || applied.Command == nil || applied.Command.RequestType != "DeclarativeManagement" {
					t.Fatalf("validated new route did not resume: %#v err=%v", applied, err)
				}
			}
		})
	}
}

func setReleaseCapabilities(t *testing.T, h *testdb.Harness, enrolment uuid.UUID, capabilities string) {
	t.Helper()
	ctx := context.Background()
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(capabilities)); err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, h, enrolment)
}

func TestProfileAuthorityDigestIsStableAfterPersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startProfileSchema(t)
	session := seedProfileOwner(ctx, t, h)
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	validator := fixtureValidator(t)
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "canonical-authority-set")
	if err != nil {
		t.Fatal(err)
	}
	var receipt []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT authorised_profile_set_digest FROM mdm_profile_intent_receipts WHERE assignment_id=$1`, delivery.AssignmentID).Scan(&receipt); err != nil {
		t.Fatal(err)
	}
	profile, err := validator.Validate([]byte(validProfileXML()), fixtureTarget())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	current, err := profileAuthorityUnion(ctx, tx, validator, enrolment, profile, fixtureTarget())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(receipt, current[:]) {
		t.Fatal("persisting the same authorized profile changes the authority-set digest")
	}
}

// Transport result history is expected to advance; profile state, manifests,
// immutable work and audit/outbox must not advance on a refused release.
func releaseEffects(t *testing.T, h *testdb.Harness) []string {
	t.Helper()
	var result []string
	for _, table := range []string{"mdm_profile_assignments", "mdm_profile_route_actions", "mdm_commands", "mdm_profile_deliveries", "mdm_profile_command_ownership", "mdm_declarations", "mdm_declaration_assignments", "mdm_enrolment_declaration_manifests", "mdm_profile_route_audit", "audit_events", "outbox_events"} {
		var value string
		if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT COALESCE(jsonb_agg(row ORDER BY row::text)::text,'[]') FROM (SELECT to_jsonb(t) AS row FROM `+table+` t) rows`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		result = append(result, value)
	}
	return result
}
