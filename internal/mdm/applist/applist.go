// Package applist reads the rows of an InstalledApplicationList answer in the
// one way every reader of a version needs.
package applist

import "slices"

// WithoutPlaceholders drops the placeholder rows that macOS can list beside an
// app during and after a package install, so that they are not read as a second
// copy. A placeholder has no size or a size of 1, repeats one value as both
// versions and shares its identifier with a row that has a real size. A row
// still installing is kept: it says that the answer is not yet final.
func WithoutPlaceholders(rows []any) []any {
	sized := make(map[string]bool)
	for _, row := range rows {
		if app, _ := row.(map[string]any); size(app) > 1 {
			if id, _ := app["Identifier"].(string); id != "" {
				sized[id] = true
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(rows), func(row any) bool {
		app, _ := row.(map[string]any)
		id, _ := app["Identifier"].(string)
		if !sized[id] || size(app) > 1 || !Settled(app) {
			return false
		}
		short, _ := app["ShortVersion"].(string)
		full, _ := app["Version"].(string)
		return short == full
	})
}

// Settled reports whether a row is not still installing. An Installing value
// that is not a boolean is not settled.
func Settled(app map[string]any) bool {
	value, present := app["Installing"]
	installing, valid := value.(bool)
	return !present || valid && !installing
}

func size(app map[string]any) uint64 {
	switch value := app["BundleSize"].(type) {
	case uint64:
		return value
	case int64:
		return uint64(max(value, 0)) // #nosec G115 -- not negative.
	}
	return 0
}
