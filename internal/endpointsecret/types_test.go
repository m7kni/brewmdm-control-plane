package endpointsecret

import (
	"encoding/json"
	"testing"
)

func TestTargetJSONUsesArraysForGroupsOnlyAndEndpointsOnlyViews(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		target Target
	}{
		{
			name:   "endpoints only",
			target: Target{EndpointIDs: []string{"77777777-7777-4777-8777-777777777777"}},
		},
		{
			name:   "groups only",
			target: Target{GroupIDs: []string{"99999999-9999-4999-8999-999999999999"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := json.Marshal(View{Targets: tc.target})
			if err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				Targets struct {
					EndpointIDs []string `json:"endpointIds"`
					GroupIDs    []string `json:"groupIds"`
				} `json:"targets"`
			}
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Targets.EndpointIDs == nil || decoded.Targets.GroupIDs == nil {
				t.Fatalf("encoded target arrays contained null: %s", encoded)
			}
		})
	}
}
