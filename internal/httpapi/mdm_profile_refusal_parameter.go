package httpapi

import (
	"fmt"
	"sync"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// refusalParameterPattern is the character class of a typed refusal's
// `parameter`: a letter first, then letters, digits, dot, underscore and hyphen.
// It matches the class the console accepts for the key path it shows.
const refusalParameterPattern = "^[A-Za-z][A-Za-z0-9._-]*$"

var refusalParameterLimit = sync.OnceValues(func() (int, error) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return 0, err
	}
	return int(limits.ProfileRefusalParameterCharacters), nil // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
})

// boundedRefusalParameter returns a typed refusal's key path when it is safe to
// echo, and "" when it is not. The path comes from the uploaded profile (a
// team or bundle identifier used as a dictionary key reaches it), so it is
// echoed only when it is within the published length and made of the published
// characters; otherwise the caller omits `parameter`. It is never truncated,
// because a cut path names a key the profile does not contain.
func boundedRefusalParameter(parameter string) string {
	limit, err := refusalParameterLimit()
	if err != nil || parameter == "" || len(parameter) > limit {
		return ""
	}
	for index := 0; index < len(parameter); index++ {
		character := parameter[index]
		letter := (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
		if letter || (index > 0 && ((character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-')) {
			continue
		}
		return ""
	}
	return parameter
}

// refusalParameterOpenAPI is the published `parameter` of a typed refusal. The
// member is optional because the writer omits an unsafe or over-long path.
func refusalParameterOpenAPI(description string) map[string]any {
	limit, err := refusalParameterLimit()
	if err != nil {
		panic(err) // the embedded limits file is validated at startup and by its own tests
	}
	return map[string]any{
		"type": "string", "minLength": 1, "maxLength": limit, "pattern": refusalParameterPattern,
		"description": description + fmt.Sprintf(" Omitted when the path is longer than %d characters or contains anything but letters, digits, dot, underscore and hyphen; it is never truncated.", limit),
	}
}

// boundRefusalParametersOpenAPI bounds the `parameter` of every published typed
// refusal in the document: any object schema that declares both `parameter` and
// `payloadType` (the supervision and raw-key refusals of the upload route and of
// the generated-profile editor saves). `parameter` stops being required there,
// because the writer omits it rather than echo an unsafe path. A constant
// `parameter` (the raw FileVault payload refusal) is left alone.
func boundRefusalParametersOpenAPI(document map[string]any) {
	var visit func(any)
	visit = func(node any) {
		switch value := node.(type) {
		case map[string]any:
			if properties, ok := value["properties"].(map[string]any); ok {
				if parameter, has := properties["parameter"].(map[string]any); has {
					if _, typed := properties["payloadType"]; typed {
						_, constant := parameter["const"]
						_, bounded := parameter["maxLength"]
						if !constant && !bounded {
							description, _ := parameter["description"].(string)
							if description == "" {
								description = "The refused key path (dotted for a nested key), or the payload type when the whole payload is refused."
							}
							properties["parameter"] = refusalParameterOpenAPI(description)
							value["required"] = withoutRequired(value["required"], "parameter")
						}
					}
				}
			}
			for _, child := range value {
				visit(child)
			}
		case []any:
			for _, child := range value {
				visit(child)
			}
		case []map[string]any:
			for _, child := range value {
				visit(child)
			}
		}
	}
	visit(document)
}

func withoutRequired(required any, name string) any {
	switch list := required.(type) {
	case []string:
		kept := make([]string, 0, len(list))
		for _, item := range list {
			if item != name {
				kept = append(kept, item)
			}
		}
		return kept
	case []any:
		kept := make([]any, 0, len(list))
		for _, item := range list {
			if text, ok := item.(string); !ok || text != name {
				kept = append(kept, item)
			}
		}
		return kept
	}
	return required
}
