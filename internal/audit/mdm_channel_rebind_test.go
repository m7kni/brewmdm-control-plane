package audit_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestMDMEnrolmentRebindRefusedRequiresKnownSubjectKind(t *testing.T) {
	subject := uuid.New()
	certificate := [32]byte{1}
	at := time.Now().UTC()
	for _, kind := range []audit.MDMRebindSubjectKind{"", "unknown"} {
		t.Run("refuse-"+string(kind), func(t *testing.T) {
			entry, err := audit.NewMDMEnrolmentRebindRefused(audit.Server(), subject, kind, certificate, at)
			if err == nil || entry != nil {
				t.Fatalf("invalid subject kind %q: entry=%v err=%v; want nil entry and refusal", kind, entry, err)
			}
		})
	}
	for _, kind := range []audit.MDMRebindSubjectKind{audit.MDMRebindSubjectEnrolment, audit.MDMRebindSubjectDeviceChannel} {
		t.Run("accept-"+string(kind), func(t *testing.T) {
			entry, err := audit.NewMDMEnrolmentRebindRefused(audit.Server(), subject, kind, certificate, at)
			if err != nil || entry == nil {
				t.Fatalf("valid subject kind %q: entry=%v err=%v", kind, entry, err)
			}
		})
	}
}
