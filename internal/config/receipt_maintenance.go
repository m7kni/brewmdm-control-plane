package config

import (
	"errors"
	"net/url"
	"strings"
)

// ErrReceiptMaintenanceConfiguration is a closed startup diagnostic. It never
// carries the URL or an underlying parser/connection error.
var ErrReceiptMaintenanceConfiguration = errors.New("BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL is missing or invalid")

// ValidReceiptMaintenanceAuthority also protects constructor callers that do
// not go through Load. Session identity/privileges are verified after login.
func ValidReceiptMaintenanceAuthority(value string, environment Environment) bool {
	if validateDatabaseAuthority(value, environment) != nil {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User == nil || parsed.User.Username() != "brewmdm_receipt_maintenance" || parsed.Fragment != "" || strings.Contains(parsed.Host, ",") {
		return false
	}
	// Do not accept startup session/role overrides or a multi-host fallback.
	// The server has one explicit authenticated pool, not a session elevation path.
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return false
	}
	for key, values := range query {
		if len(values) != 1 || values[0] == "" {
			return false
		}
		switch key {
		case "sslmode", "sslrootcert", "connect_timeout":
		default:
			return false
		}
	}
	return true
}
