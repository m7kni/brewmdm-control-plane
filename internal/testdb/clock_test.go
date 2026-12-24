package testdb

import (
	"strings"
	"testing"
	"time"
)

func TestValidateClockSkewAcceptsBoundedDifference(t *testing.T) {
	host := time.Date(2026, time.August, 15, 11, 0, 0, 0, time.UTC)
	database := host.Add(4 * time.Second)

	if err := validateClockSkew(host, database, 5*time.Second); err != nil {
		t.Fatalf("validateClockSkew() error = %v", err)
	}
}

func TestValidateClockSkewRefusesEitherDirection(t *testing.T) {
	host := time.Date(2026, time.August, 15, 11, 0, 0, 0, time.UTC)

	for _, test := range []struct {
		name     string
		database time.Time
		wantSkew string
	}{
		{name: "host ahead", database: host.Add(-13 * time.Minute), wantSkew: "13m0s"},
		{name: "database ahead", database: host.Add(9 * time.Second), wantSkew: "9s"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateClockSkew(host, test.database, 5*time.Second)
			if err == nil {
				t.Fatal("validateClockSkew() error = nil")
			}
			for _, want := range []string{
				"host=2026-08-15T11:00:00Z",
				"database=" + test.database.Format(time.RFC3339Nano),
				"skew=" + test.wantSkew,
				"resynchronise or restart the container runtime",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("validateClockSkew() error = %q, want substring %q", err, want)
				}
			}
		})
	}
}
