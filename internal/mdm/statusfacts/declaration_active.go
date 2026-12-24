package statusfacts

// managementDeclarationClass is the declaration class outside activation.
const managementDeclarationClass = "management"

// DeclarationReportedActive reports whether a device's report of a declaration
// counts as active. A management declaration takes no part in activation: Apple
// documents its active state as always false, so validity alone decides it,
// whatever it reports. Every surface that reads a reported state uses this rule
// or DeclarationReportedInactiveSQL, its SQL form.
func DeclarationReportedActive(class string, active bool) bool {
	return active || class == managementDeclarationClass
}

// DeclarationReportedInactiveSQL is the SQL condition for a report that does not
// count as active. class and item are the caller's SQL expressions for the
// declaration class and the reported item.
func DeclarationReportedInactiveSQL(class, item string) string {
	return item + `->'active' IS DISTINCT FROM 'true'::jsonb AND ` + class + ` IS DISTINCT FROM '` + managementDeclarationClass + `'`
}
