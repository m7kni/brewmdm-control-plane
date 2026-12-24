package scim

import (
	"context"
	"errors"
	"testing"
)

// scimNameClasses is one code point per class the identity-provider ingress strips.
var scimNameClasses = []struct {
	class string
	char  string
}{
	{"line separator", "\u2028"}, {"paragraph separator", "\u2029"},
	{"left-to-right mark", "\u200e"}, {"right-to-left mark", "\u200f"}, {"arabic letter mark", "\u061c"},
	{"zero width space", "\u200b"}, {"zero width non-joiner", "\u200c"}, {"zero width joiner", "\u200d"}, {"word joiner", "\u2060"},
	{"byte order mark", "\ufeff"},
	{"bidi embedding", "\u202a"}, {"bidi override", "\u202e"}, {"bidi isolate", "\u2066"}, {"pop isolate", "\u2069"},
}

func TestIdentityProviderNamesLoseInvisibleAndBidirectionalCharactersAndTheUserIsAccepted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, userID, _ := seedOIDCIdentityOnly(ctx, t, harness, "operator", "decorated-subject")
	seedActiveCredential(ctx, t, harness, actor)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range scimNameClasses {
		decorated := "Ada " + test.char + "Exam" + test.char + "ple" + test.char
		saved, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "decorated-subject", UserName: "person@example.test", DisplayName: &decorated, Active: true})
		if err != nil {
			t.Fatalf("%s: UpsertUser error = %v, want the user accepted", test.class, err)
		}
		if saved.DisplayName == nil || *saved.DisplayName != "Ada Example" {
			t.Fatalf("%s: returned name = %v, want the stripped name", test.class, saved.DisplayName)
		}
		var persisted, source string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name, display_name_source FROM users WHERE id=$1`, userID).Scan(&persisted, &source); err != nil || persisted != "Ada Example" || source != "scim" {
			t.Fatalf("%s: stored name = %q source=%q err=%v, want the stripped name from scim", test.class, persisted, source, err)
		}
		got, err := service.GetUser(ctx, saved.ID)
		if err != nil || got.DisplayName == nil || *got.DisplayName != "Ada Example" {
			t.Fatalf("%s: GetUser = %#v err=%v, want the stripped name", test.class, got, err)
		}
		// Reset so the next class proves a write, not a leftover.
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET display_name=NULL,display_name_source=NULL,display_name_updated_at=NULL,display_name_updated_by_user_id=NULL WHERE id=$1`, userID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIdentityProviderNameOfOnlyInvisibleCharactersProvisionsTheUserWithNoName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, userID, _ := seedOIDCIdentityOnly(ctx, t, harness, "operator", "hollow-subject")
	seedActiveCredential(ctx, t, harness, actor)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	// A name already stored from the provider is replaced by the absent name,
	// exactly as when the provider sends no displayName.
	prior := "Previous Name"
	if _, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "hollow-subject", UserName: "person@example.test", DisplayName: &prior, Active: true}); err != nil {
		t.Fatal(err)
	}
	hollow := "\u200b\u200e\ufeff\u2028\u202e"
	saved, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "hollow-subject", UserName: "person@example.test", DisplayName: &hollow, Active: true})
	if err != nil {
		t.Fatalf("UpsertUser error = %v, want the user accepted", err)
	}
	if saved.DisplayName != nil {
		t.Fatalf("returned name = %q, want none", *saved.DisplayName)
	}
	var name, source *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name, display_name_source FROM users WHERE id=$1`, userID).Scan(&name, &source); err != nil || name != nil || source != nil {
		t.Fatalf("stored name=%v source=%v err=%v, want no name and no source", name, source, err)
	}
}

func TestIdentityProviderNamesThatAreMalformedForOtherReasonsAreStillRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, userID, _ := seedOIDCIdentityOnly(ctx, t, harness, "operator", "refused-subject")
	seedActiveCredential(ctx, t, harness, actor)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", " ", " Ada", "Ada ", "Ada\x00Example", "Ada\x1bExample", "Ada\xffExample", "A\u200bd\x00a"} {
		value := name
		if _, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "refused-subject", UserName: "person@example.test", DisplayName: &value, Active: true}); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("UpsertUser(%q) error = %v, want ErrInvalidRequest", name, err)
		}
	}
	var name *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, userID).Scan(&name); err != nil || name != nil {
		t.Fatalf("a refused name changed the stored name: %v err=%v", name, err)
	}
}

// Stripping can leave padding behind; a name changed by stripping is trimmed and
// accepted, including on the PATCH reactivation path that re-submits the stored name.
func TestIdentityProviderNameWithInvisibleCharacterNextToPaddingIsTrimmedAndAccepted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, userID, _ := seedOIDCIdentityOnly(ctx, t, harness, "operator", "padded-subject")
	seedActiveCredential(ctx, t, harness, actor)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ sent, want string }{
		{"\u200b Ada Example", "Ada Example"}, {"Ada Example \u200f", "Ada Example"}, {"\u200f Ada Example \u200f", "Ada Example"},
	} {
		sent := test.sent
		saved, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "padded-subject", UserName: "person@example.test", DisplayName: &sent, Active: true})
		if err != nil || saved.DisplayName == nil || *saved.DisplayName != test.want {
			t.Fatalf("UpsertUser(%q) = %v, %v, want the user accepted with %q", test.sent, saved.DisplayName, err, test.want)
		}
		var persisted string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, userID).Scan(&persisted); err != nil || persisted != test.want {
			t.Fatalf("stored name for %q = %q err=%v, want %q", test.sent, persisted, err, test.want)
		}
	}
	// Invisible characters around whitespace only leave nothing: no stored name.
	hollow := "\u200b \u200f"
	saved, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "padded-subject", UserName: "person@example.test", DisplayName: &hollow, Active: true})
	if err != nil || saved.DisplayName != nil {
		t.Fatalf("UpsertUser(hollow with padding) = %v, %v, want the user accepted with no name", saved.DisplayName, err)
	}
	var name *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, userID).Scan(&name); err != nil || name != nil {
		t.Fatalf("stored name = %v err=%v, want none", name, err)
	}
}
