package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

// mdmIdempotencyKeySchema is the OpenAPI schema of an owner MDM route's
// Idempotency-Key header, bounded by api/mdm-settings-limits.v1.json.
func mdmIdempotencyKeySchema() map[string]any {
	limits := adminapi.MustMDMSettingsLimitsV1()
	return map[string]any{"type": "string", "minLength": limits.IdempotencyKeyMinimumASCIIBytes, "maxLength": limits.IdempotencyKeyMaximumASCIIBytes}
}

// mdmIdempotencyKeyMinimumSchema is the schema for a route that bounds the
// key's length from below only.
func mdmIdempotencyKeyMinimumSchema() map[string]any {
	return map[string]any{"type": "string", "minLength": adminapi.MustMDMSettingsLimitsV1().IdempotencyKeyMinimumASCIIBytes}
}
