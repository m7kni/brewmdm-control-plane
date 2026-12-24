package profiles

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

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
