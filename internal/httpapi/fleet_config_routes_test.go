package httpapi

import (
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestFleetConfigBrowserLimitAuthority(t *testing.T) {
	t.Parallel()
	bound, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	budget := fleetBrowserBudget{windows: map[string]fleetBrowserWindow{}}
	now := time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC)
	for i := uint64(0); i < bound.BrowserRequestsPerWindow; i++ {
		if retry, available := budget.admit("authority-session", now); retry != 0 || !available {
			t.Fatal("authority window refused too early")
		}
	}
	if retry, available := budget.admit("authority-session", now); retry < 1 || !available {
		t.Fatal("browser budget ignored requests authority")
	}
	if retry, available := budget.admit("authority-session", now.Add(time.Duration(bound.BrowserWindowSeconds)*time.Second)); retry != 0 || !available { // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		t.Fatal("browser budget ignored window authority")
	}
}

func TestFleetConfigBrowserWindowIsSessionBoundAndResets(t *testing.T) {
	t.Parallel()
	budget := fleetBrowserBudget{windows: map[string]fleetBrowserWindow{}}
	now := time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 60; i++ {
		if retry, available := budget.admit("session-a", now); retry != 0 || !available {
			t.Fatalf("admission %d retry=%d available=%t", i+1, retry, available)
		}
	}
	if retry, available := budget.admit("session-a", now.Add(29500*time.Millisecond)); retry != 31 || !available {
		t.Fatalf("retry=%d available=%t", retry, available)
	}
	if retry, available := budget.admit("session-b", now.Add(30*time.Second)); retry != 0 || !available {
		t.Fatal("another session shares budget")
	}
	if retry, available := budget.admit("session-a", now.Add(time.Minute)); retry != 0 || !available {
		t.Fatal("window did not reset at its boundary")
	}
}
