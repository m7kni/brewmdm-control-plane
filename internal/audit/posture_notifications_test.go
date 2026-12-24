package audit

import (
	"strings"
	"testing"
	"time"
)

func TestPostureNotificationFactsAreClosedAndServerOwned(t *testing.T) {
	at := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	recovery, err := NewPostureDeviceRecoveredEvent(Server(), postureEnrolment, "macos")
	if err != nil {
		t.Fatal(err)
	}
	expiry, err := NewPostureExceptionExpiredEvent(Server(), postureEnrolment, postureEnrolment, "macos", "firewall", "cohort", at, 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Entry{recovery, expiry} {
		r, err := postgresEvent(e)
		if err != nil {
			t.Fatal(err)
		}
		if r.actor.Valid || r.actorDevice.Valid || r.subject.String() != postureEnrolment {
			t.Fatal("notification fact has wrong actor/subject")
		}
		if strings.Contains(string(r.data), "generation") {
			t.Fatal("Owner intent was attributed to an authentication generation")
		}
	}
	if e, err := NewPostureDeviceRecoveredEvent(nil, postureEnrolment, "macos"); err == nil || e != nil {
		t.Fatal("recovery accepted nonserver actor")
	}
	for _, scope := range []string{"device", "cohort", "raw evidence"} {
		revision := int64(1)
		if scope == "cohort" {
			revision = 0
		}
		if e, err := NewPostureExceptionExpiredEvent(Server(), postureEnrolment, postureEnrolment, "macos", "firewall", scope, at, revision); err == nil || e != nil {
			t.Fatalf("accepted scope/revision %s/%d", scope, revision)
		}
	}
}
