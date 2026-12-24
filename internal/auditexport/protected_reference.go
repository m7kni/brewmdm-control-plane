package auditexport

import "strings"

// ProtectedReferencePrefix starts the text that stands in a stored declaration
// payload where a sealed value belongs (a relay authentication header, #1723).
// Only the server writes it, and no read shows it.
const ProtectedReferencePrefix = "BREWMDM-PROTECTED:"

// ProtectedReference reports whether a payload member is such a reference. It
// names a server-made marker, never secret content.
func ProtectedReference(value any) bool {
	text, ok := value.(string)
	return ok && strings.HasPrefix(text, ProtectedReferencePrefix)
}
