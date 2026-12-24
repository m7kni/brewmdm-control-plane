package schema

import "sync"

// SingleCopyProfilePayload reports whether Apple allows only one installed copy
// of the profile payload type on the OS, named as Apple's schema names it
// ("iOS", "macOS"). Several schema files can share one payload type: it is
// single-copy when at least one of them says so and none allows several.
func SingleCopyProfilePayload(payloadType, os string) bool {
	return singleCopyProfilePayloads()[[2]string{payloadType, os}]
}

var singleCopyProfilePayloads = sync.OnceValue(func() map[[2]string]bool {
	out := map[[2]string]bool{}
	for _, item := range Items {
		if item.Family != FamilyProfile || item.Path != "" {
			continue
		}
		for _, support := range item.Support {
			if support.Multiple == nil {
				continue
			}
			key := [2]string{item.Name, support.OS}
			single, seen := out[key]
			out[key] = !*support.Multiple && (!seen || single)
		}
	}
	return out
})
