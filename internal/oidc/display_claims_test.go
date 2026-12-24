package oidc

import (
	"encoding/json"
	"testing"
)

func TestOIDCDisplayClaimsClearAmbiguityIndependently(t *testing.T) {
	for _, tc := range []struct{ name, claims, want string }{
		{"duplicate name", `{"name":"first","n\u0061me":"second","email":"display@fixture.example.test","email_verified":true}`,
			`{"name":null,"email":"display@fixture.example.test","emailVerified":true}`},
		{"duplicate address", `{"name":"fixture","email":"first@fixture.example.test","email":"second@fixture.example.test","email_verified":true}`,
			`{"name":"fixture","email":null,"emailVerified":null}`},
		{"duplicate verification", `{"name":"fixture","email":"display@fixture.example.test","email_verified":false,"email_verified":true,"email_verified":true}`,
			`{"name":"fixture","email":null,"emailVerified":null}`},
		{"ill-formed UTF-8", "{\"name\":\"\xff\",\"email\":\"display@fixture.example.test\",\"email_verified\":true}",
			`{"name":null,"email":"display@fixture.example.test","emailVerified":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var payload oidcDisplayPayload
			if err := json.Unmarshal([]byte(tc.claims), &payload); err != nil {
				t.Fatal("optional claim invalidated the payload")
			}
			sealedShape, err := json.Marshal(payload)
			if err != nil || string(sealedShape) != tc.want {
				t.Fatal("ambiguous or malformed member did not clear independently")
			}
		})
	}
}
