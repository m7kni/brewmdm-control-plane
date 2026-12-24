package audit_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// A profile identifier is persisted in varchar(1024), which counts characters,
// so one of 1024 multi-byte characters is stored and must not stop the release.
func TestMDMADEReleaseTimedOutAcceptsThePersistedIdentifierDomain(t *testing.T) {
	at := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	start := at.Add(-31 * time.Minute)
	multiByte := strings.Repeat("é", 1024)
	if len(multiByte) <= 1024 {
		t.Fatalf("fixture is %d bytes, want more than 1024", len(multiByte))
	}
	if _, err := audit.NewMDMADEReleaseTimedOut(audit.Server(), uuid.New(), start, []string{multiByte}, false, at); err != nil {
		t.Fatalf("1024 characters: %v", err)
	}
	if _, err := audit.NewMDMADEReleaseTimedOut(audit.Server(), uuid.New(), start, []string{multiByte + "é"}, false, at); err == nil {
		t.Fatal("1025 characters admitted")
	}
	if _, err := audit.NewMDMADEReleaseTimedOut(audit.Server(), uuid.New(), start, []string{"bad\xff"}, false, at); err == nil {
		t.Fatal("invalid UTF-8 admitted")
	}
}

func TestMDMADEReleaseTimedOutRefusesAnEmptyOrInvalidCause(t *testing.T) {
	at := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	start := at.Add(-31 * time.Minute)
	subject := uuid.New()
	if _, err := audit.NewMDMADEReleaseTimedOut(audit.Server(), subject, start, []string{"com.example.one"}, false, at); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.NewMDMADEReleaseTimedOut(audit.Server(), subject, start, nil, true, at); err != nil {
		t.Fatal(err)
	}
	many := make([]string, audit.MDMADEReleaseUnmetProfilesLimit+5)
	for i := range many {
		many[i] = "com.example." + strconv.Itoa(i)
	}
	if _, err := audit.NewMDMADEReleaseTimedOut(audit.Server(), subject, start, many, false, at); err != nil {
		t.Fatalf("more unmet profiles than the named limit: %v", err)
	}
	for name, call := range map[string]func() (audit.Entry, error){
		"no cause": func() (audit.Entry, error) {
			return audit.NewMDMADEReleaseTimedOut(audit.Server(), subject, start, nil, false, at)
		},
		"no subject": func() (audit.Entry, error) {
			return audit.NewMDMADEReleaseTimedOut(audit.Server(), uuid.Nil, start, []string{"a"}, false, at)
		},
		"future start": func() (audit.Entry, error) {
			return audit.NewMDMADEReleaseTimedOut(audit.Server(), subject, at.Add(time.Minute), []string{"a"}, false, at)
		},
		"empty identifier": func() (audit.Entry, error) {
			return audit.NewMDMADEReleaseTimedOut(audit.Server(), subject, start, []string{""}, false, at)
		},
	} {
		if _, err := call(); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}
