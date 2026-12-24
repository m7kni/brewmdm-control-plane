package ade

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestPublicProfileMethods(t *testing.T) {
	t.Parallel()
	definition := ProfileDefinition{ProfileName: "Synthetic Mac profile", URL: "https://mdm.example.invalid/mdm/v1/ade/enrol", IsMandatory: true, IsSupervised: true, AwaitDeviceConfigured: true, SkipSetupItems: []string{}}
	c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/session":
			return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
		case r.URL.Path == "/profile" && r.Method == "POST":
			body, _ := io.ReadAll(r.Body)
			var fields map[string]json.RawMessage
			if json.Unmarshal(body, &fields) != nil || fields["devices"] != nil || fields["do_not_use_profile_from_backup"] != nil || string(fields["await_device_configured"]) != "true" {
				t.Fatal("profile definition emitted assignment/iOS fields or lost hold")
			}
			return response(200, `{"profile_uuid":"opaque +/identifier"}`, ""), nil
		case r.URL.Path == "/profile" && r.Method == "GET":
			if r.URL.Query().Get("profile_uuid") != "opaque +/identifier" {
				t.Fatal("opaque profile identifier escaped incorrectly")
			}
			body, _ := json.Marshal(definition)
			return response(200, string(body), ""), nil
		default:
			t.Fatal("unexpected request")
			return nil, nil
		}
	})
	id, err := c.DefineProfile(context.Background(), definition)
	if err != nil || id != "opaque +/identifier" {
		t.Fatalf("define profile public boundary %v", err)
	}
	read, err := c.FetchProfile(context.Background(), id)
	if err != nil || read.ProfileName != definition.ProfileName || !read.AwaitDeviceConfigured {
		t.Fatalf("fetch profile public boundary %v", err)
	}
	ios := false
	definition.IsMultiUser = &ios
	_, err = c.DefineProfile(context.Background(), definition)
	errorCode(t, err, "invalid-response")
}
