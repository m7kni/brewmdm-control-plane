package httpapi

import (
	"maps"
	"slices"
)

func withUUIDPath(item map[string]any, names ...string) map[string]any {
	for _, name := range names {
		withPathParameter(item, name, map[string]any{"type": "string", "format": "uuid"})
	}
	return item
}

// Add the parameter to each operation of a new path item. Some builders
// share the operation (including unsupported HEAD) or its header slice.
func withPathParameter(item map[string]any, name string, schema map[string]any) map[string]any {
	param := map[string]any{"in": "path", "name": name, "required": true, "schema": schema}
	for method, raw := range item {
		op := maps.Clone(raw.(map[string]any))
		switch params := op["parameters"].(type) {
		case nil:
			op["parameters"] = []map[string]any{param}
		case []map[string]any:
			op["parameters"] = append(slices.Clone(params), param)
		case []any:
			op["parameters"] = append(slices.Clone(params), param)
		}
		item[method] = op
	}
	return item
}

// A 405-only HEAD entry still has to be a valid operation. Copy the
// sibling's path parameters, without its query or authentication headers.
func addUnsupportedHeadParameters(document map[string]any) {
	paths := document["paths"].(map[string]any)
	for _, raw := range paths {
		item, _ := raw.(map[string]any)
		head, _ := item["head"].(map[string]any)
		responses, _ := head["responses"].(map[string]any)
		if len(responses) != 1 || responses["405"] == nil || head["parameters"] != nil {
			continue
		}
		for _, method := range []string{"get", "post"} {
			op, _ := item[method].(map[string]any)
			var params []map[string]any
			switch all := op["parameters"].(type) {
			case []map[string]any:
				params = all
			case []any:
				for _, value := range all {
					p, _ := value.(map[string]any)
					params = append(params, p)
				}
			}
			var path []map[string]any
			for _, p := range params {
				if p["in"] == "path" {
					path = append(path, p)
				}
			}
			if len(path) > 0 {
				head = maps.Clone(head)
				head["parameters"] = path
				item["head"] = head
				break
			}
		}
	}
}
