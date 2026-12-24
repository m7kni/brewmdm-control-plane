// Package userenrollment holds the single refusal every generic MDM queue
// writer applies to a User Enrollment (personally owned) enrolment before it
// enqueues a command. It reads Apple's generated tables and nothing else.
package userenrollment

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// ErrRefused marks a command the generated Apple tables do not permit on a User
// Enrollment target. The wrapped error carries Apple's reason; callers map it to
// their own closed refusal.
var ErrRefused = errors.New("MDM command is not available for User Enrollment")

// CommandRefusal is the decision for one command on a canonical target. It has
// no opinion on any other enrolment. A command the generated tables do not know,
// or do not support on the platform, is refused as well: a personal device
// receives only what Apple's tables positively allow it.
func CommandRefusal(requestType string, target schema.Target) error {
	if target.Enrollment != "user" {
		return nil
	}
	if err := schema.Validate(schema.FamilyCommand, requestType, target); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return nil
}

// RefuseCommand applies CommandRefusal to the stored enrolment inside the
// caller's transaction. An enrolment that is not a User Enrollment is untouched;
// a User Enrollment whose target cannot be read fails closed.
func RefuseCommand(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, requestType string) error {
	var userEnrollment bool
	if err := tx.QueryRow(ctx, `SELECT enrolment_type IN ('user-enrollment-device','user-enrollment') FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&userEnrollment); err != nil {
		return err
	}
	if !userEnrollment {
		return nil
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return fmt.Errorf("%w: target unavailable", ErrRefused)
	}
	target.Enrollment = "user"
	return CommandRefusal(requestType, target)
}
