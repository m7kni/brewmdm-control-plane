package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestDirectProfileLifecycle(t *testing.T) {
	t.Parallel()
	h := startProfileSchema(t)
	ctx := t.Context()
	owner := seedProfileOwner(ctx, t, h)
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	settings := singlePayloadProfile(t, "com.apple.SoftwareUpdate", map[string]any{"AutomaticCheckEnabled": true})
	set := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if result, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil || result.RowsAffected() != 1 {
			t.Fatalf("fixture change: %v, %v", result, err)
		}
	}
	const version = `UPDATE mdm_devices SET os_version=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`
	assign := func(t *testing.T, id uuid.UUID, raw []byte) Delivery {
		t.Helper()
		delivery, err := service.Upload(ctx, owner, id.String(), raw, uuid.NewString())
		if err != nil {
			t.Fatal(err)
		}
		return delivery
	}
	checkQueue := func(t *testing.T, delivery Delivery, want int) {
		t.Helper()
		var count int
		err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_command_ownership ownership
JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id JOIN mdm_commands command ON command.id=queue.command_id
WHERE ownership.assignment_id=$1 AND queue.state='queued' AND command.request_type='RemoveProfile'`, delivery.AssignmentID).Scan(&count)
		if err != nil || count != want {
			t.Fatalf("queued RemoveProfile for %s: %d, %v, want %d", delivery.ProfileIdentifier, count, err, want)
		}
	}
	t.Run("resume", func(t *testing.T) {
		id := seedProfileDeliveryTarget(ctx, t, h)
		set(t, version, id, "26.0")
		delivery := assign(t, id, settings)
		set(t, version, id, "27.0")
		set(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id)
		err := storepkg.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			scope, err := mdm.LockTargetMutationSet(ctx, tx, []uuid.UUID{id})
			if err != nil {
				return err
			}
			return store.WithdrawDirectAssignmentsTx(ctx, tx, scope, owner, []uuid.UUID{id}, delivery.ProfileIdentifier, uuid.NewString())
		})
		if err != nil {
			t.Fatal(err)
		}
		checkQueue(t, delivery, 0)
		set(t, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa' WHERE id=$1`, id)
		if err := store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		checkQueue(t, delivery, 1)
	})
	t.Run("single", func(t *testing.T) {
		id := seedProfileDeliveryTarget(ctx, t, h)
		set(t, version, id, "26.0")
		delivery := assign(t, id, settings)
		set(t, version, id, "27.0")
		if _, err := service.Upload(ctx, owner, id.String(), settings, uuid.NewString()); !errors.Is(err, schema.ErrRemovedAtOS) {
			t.Fatalf("install verdict: %v", err)
		}
		if _, err := service.Remove(ctx, owner, id.String(), delivery.ProfileIdentifier, uuid.NewString()); err != nil {
			t.Fatalf("single assignment removal: %v", err)
		}
		checkQueue(t, delivery, 1)
	})
	t.Run("multiple", func(t *testing.T) {
		id := seedProfileDeliveryTarget(ctx, t, h)
		set(t, version, id, "26.0")
		assign(t, id, settings)
		other := strings.NewReplacer("com.example.profile", "com.example.other", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", uuid.NewString()).Replace(validProfileXML())
		delivery := assign(t, id, []byte(other))
		set(t, version, id, "27.0")
		if _, err := service.Remove(ctx, owner, id.String(), delivery.ProfileIdentifier, uuid.NewString()); err != nil {
			t.Fatalf("second assignment removal: %v", err)
		}
		checkQueue(t, delivery, 1)
	})
	t.Run("integrity", func(t *testing.T) {
		id := seedProfileDeliveryTarget(ctx, t, h)
		set(t, version, id, "26.0")
		delivery := assign(t, id, settings)
		set(t, `UPDATE mdm_profiles SET raw_profile=raw_profile || ' '::bytea WHERE id=$1`, delivery.ProfileID)
		if _, err := service.Remove(ctx, owner, id.String(), delivery.ProfileIdentifier, uuid.NewString()); !errors.Is(err, ErrInvalidDelivery) {
			t.Fatalf("integrity verdict: %v", err)
		}
		checkQueue(t, delivery, 0)
	})
}

// The withdrawal asks for the authority that a single removal asks for, and
// leaves alone the profiles that BrewMDM's own producers install.
func TestWithdrawDirectAssignmentsRefuses(t *testing.T) {
	t.Parallel()
	h := startProfileSchema(t)
	ctx := t.Context()
	owner, auditor := seedProfileOwner(ctx, t, h), seedProfileOwnerWithRole(ctx, t, h, "auditor")
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	delivery, err := service.Upload(ctx, owner, enrolment.String(), []byte(validProfileXML()), "withdraw-refusals-upload")
	if err != nil {
		t.Fatal(err)
	}
	withdrawAs := func(session auth.Session, identifier, key string) error {
		return storepkg.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			scope, err := mdm.LockTargetMutationSet(ctx, tx, []uuid.UUID{enrolment})
			if err != nil {
				return err
			}
			return store.WithdrawDirectAssignmentsTx(ctx, tx, scope, session, []uuid.UUID{enrolment}, identifier, key)
		})
	}
	withdraw := func(session auth.Session, identifier string) error {
		return withdrawAs(session, identifier, "withdraw-refusals-"+uuid.NewString())
	}
	if err := withdraw(auditor, delivery.ProfileIdentifier); !errors.Is(err, ErrForbidden) {
		t.Errorf("withdrawal by an auditor: %v, want forbidden", err)
	}
	for _, identifier := range []string{"app.brewmdm.enrollment", "com.brewmdm.layer.example", serviceCertificateIdentifierPrefix + "example"} {
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET profile_identifier=$2 WHERE id=$1`, delivery.AssignmentID, identifier); err != nil {
			t.Fatal(err)
		}
		if err := withdraw(owner, identifier); !errors.Is(err, ErrForbidden) {
			t.Errorf("withdrawal of %s: %v, want forbidden", identifier, err)
		}
	}
	set := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	set(`UPDATE mdm_profile_assignments SET profile_identifier=$2 WHERE id=$1`, delivery.AssignmentID, delivery.ProfileIdentifier)
	// Nothing is known to be allowed on a device of an unknown kind, whether it
	// can take a command now or only later.
	const system = `UPDATE mdm_devices SET platform=$2,model_family=$3 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`
	set(system, enrolment, nil, nil)
	if err := withdraw(owner, delivery.ProfileIdentifier); !errors.Is(err, ErrForbidden) {
		t.Errorf("withdrawal from an unknown kind of device: %v, want forbidden", err)
	}
	set(`UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, enrolment)
	if err := withdraw(owner, delivery.ProfileIdentifier); !errors.Is(err, ErrInvalidDelivery) {
		t.Errorf("withdrawal from an unknown kind of device that is away: %v, want an invalid delivery", err)
	}
	set(`UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa' WHERE id=$1`, enrolment)
	set(system, enrolment, "macos", "Mac")
	// The same call goes through once nothing refuses it, and its key works once.
	const key = "withdraw-refusals-once"
	if err := withdrawAs(owner, delivery.ProfileIdentifier, key); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, owner, enrolment.String(), []byte(validProfileXML()), "withdraw-refusals-upload-again"); err != nil {
		t.Fatal(err)
	}
	if err := withdrawAs(owner, delivery.ProfileIdentifier, key); !errors.Is(err, ErrConflict) {
		t.Errorf("withdrawal under a used key: %v, want a conflict", err)
	}
	var wanted bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT desired_present FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&wanted); err != nil || !wanted {
		t.Errorf("the refused withdrawal left the profile wanted=%t, %v", wanted, err)
	}
}
