package statusfacts

// PlatformView presents a typed document without the items its platform never
// subscribes to. applicable is the platform's subscription set, taken from the
// per-platform registry by the caller. The result keeps the document invariant
// that its version names exactly its items, so it is the registered version
// whose definitions are the document's items restricted to applicable: a Mac
// read of a current (version 5) document is the version 6 document, without the
// iOS-only items. The presentation-only version 6 is searched first, then the
// retained formats from newest to oldest.
//
// It reports false, with the document returned unchanged, when no registered
// version has exactly that item set (a platform whose subscription is only a
// part of the registry, or an unknown platform); the caller then presents the
// whole document. Item values and provenance are carried over untouched.
func PlatformView(document DeviceFacts, applicable []string) (DeviceFacts, bool) {
	inScope := make(map[string]bool, len(applicable))
	for _, name := range applicable {
		inScope[name] = true
	}
	kept := make([]Item, 0, len(document.Items))
	for _, item := range document.Items {
		if inScope[item.StatusItem] {
			kept = append(kept, item)
		}
	}
	if len(kept) == len(document.Items) {
		return document, true
	}
	for version := SchemaVersionV6; version >= SchemaVersionV1; version-- {
		definitions, err := DefinitionsForVersion(version)
		if err != nil || len(definitions) != len(kept) {
			continue
		}
		same := true
		for index, definition := range definitions {
			if definition.Name != kept[index].StatusItem {
				same = false
				break
			}
		}
		if !same {
			continue
		}
		view := DeviceFacts{SchemaVersion: version, Items: append([]Item(nil), kept...)}
		if Validate(view) != nil {
			return document, false
		}
		return view, true
	}
	return document, false
}
