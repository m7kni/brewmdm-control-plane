package config_test

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestReceiptMaintenanceRequiresIndependentVerifiedAuthority(t *testing.T) {
	const key = "BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL"
	for name, value := range map[string]string{
		"absent": "", "empty": "", "app fallback": databaseAuthority("brewmdm_app", "receipt-sentinel", "db.invalid", "verify-full"),
		"unsafe TLS": databaseAuthority("brewmdm_receipt_maintenance", "receipt-sentinel", "db.invalid", "disable"),
		"malformed":  "postgres://receipt-sentinel%invalid", "session role override": databaseAuthority("brewmdm_receipt_maintenance", "receipt-sentinel", "db.invalid", "verify-full") + "&options=-c%20role%3Dbrewmdm_app",
	} {
		t.Run(name, func(t *testing.T) {
			values := validConfiguration()
			if name == "absent" {
				delete(values, key)
			} else {
				values[key] = value
			}
			_, err := config.Load(mapLookup(values))
			if err == nil {
				t.Fatal("accepted missing/unsafe receipt authority")
			}
			if !strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "receipt-sentinel") {
				t.Fatalf("unsafe/unhelpful configuration error: %v", err)
			}
		})
	}
	values := validConfiguration()
	values[key] = databaseAuthority("brewmdm_receipt_maintenance", "receipt-sentinel", "db.invalid", "verify-full")
	if _, err := config.Load(mapLookup(values)); err != nil {
		t.Fatal(err)
	}
}
