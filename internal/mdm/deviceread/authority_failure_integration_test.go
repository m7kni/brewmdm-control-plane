package deviceread

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// A database failure while the reader's authority is resolved is an unavailable
// read. It is never a refusal, which would tell an Owner to restore an identity
// or a connection that is active.
func TestEnrolmentReadReportsAFailedAuthorityQueryAsUnavailable(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	user, sid := seedDeviceReadSession(ctx, t, h)
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession}
	if _, err := service.Enrolment(ctx, session, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read of an unknown enrolment = %v, want not found", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `REVOKE SELECT ON oidc_identities FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Enrolment(ctx, session, uuid.NewString()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("read with a failed authority query = %v, want unavailable", err)
	}
}
