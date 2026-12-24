package builderread

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"

// DeclarationStateSQL classifies one assigned declaration against the
// enrolment's reported item for it. The caller supplies `h.server_token` (the
// declaration's current revision token) and `rep.item` (the reported item, or
// NULL when the device has not reported it). It is the single definition of
// the drift states shared by the library roll-up and the per-device effective
// configuration read; the states are pending, stale-token, invalid, inactive
// and matched, and DeclarationStateWord maps each to its status word. class is
// the caller's SQL expression for the declaration class.
func DeclarationStateSQL(class string) string {
	return `CASE
    WHEN rep.item IS NULL THEN 'pending'
    WHEN rep.item->>'server-token' IS DISTINCT FROM h.server_token THEN 'stale-token'
    WHEN rep.item->>'valid' IS DISTINCT FROM 'valid' THEN 'invalid'
    WHEN ` + statusfacts.DeclarationReportedInactiveSQL(class, "rep.item") + ` THEN 'inactive'
    ELSE 'matched' END`
}

// DeclarationReportKeySQL names the status-report array that carries a
// declaration of the class in `d.declaration_class`.
const DeclarationReportKeySQL = `CASE d.declaration_class WHEN 'activation' THEN 'activations' WHEN 'configuration' THEN 'configurations'
      WHEN 'asset' THEN 'assets' ELSE 'management' END`

// DeclarationStateWord maps a DeclarationStateSQL state to the status word the
// library rolls up: matched is OK; invalid is FAIL; pending, stale-token and
// inactive are WARN. Anything else carries no claim (INFO).
func DeclarationStateWord(state string) string {
	switch state {
	case "matched":
		return StatusOK
	case "invalid":
		return StatusFail
	case "pending", "stale-token", "inactive":
		return StatusWarn
	default:
		return StatusInfo
	}
}

// OperatorDeclarationSQL is the origin predicate for operator-authored
// declarations (alias `d`), so other readers share the one reviewed site.
func OperatorDeclarationSQL() string { return operatorDeclarationPredicate() }
