package oidc

import (
	"encoding/json"
	"testing"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestReportContactClaimKeepsDirectoryEmailOutOfIdentityMatching(t *testing.T) {
	const (
		emailClaim = `"email":"Report.User@EXAMPLE.TEST"`
		canonical  = "Report.User@example.test"
	)
	// These dependencies only enable reading the existing verified claim.
	// Preparing a pending claim does not open a cipher or touch the database.
	service := NewService(ServiceConfig{StartupBinding: &StartupBinding{}, ContactCipher: &brewcrypto.TxCipherFactory{}})
	for _, tc := range []struct {
		name, members, reportSource string
		verifiedIdentityEmail       bool
	}{
		{name: "verification absent", members: emailClaim, reportSource: "oidc_directory"},
		{name: "literal true", members: emailClaim + `,"email_verified": true `, reportSource: "oidc", verifiedIdentityEmail: true},
		{name: "explicit false", members: emailClaim + `,"email_verified":false`},
		{name: "explicit null", members: emailClaim + `,"email_verified":null`},
		{name: "string verification", members: emailClaim + `,"email_verified":"true"`},
		{name: "numeric verification", members: emailClaim + `,"email_verified":1`},
		{name: "object verification", members: emailClaim + `,"email_verified":{}`},
		{name: "array verification", members: emailClaim + `,"email_verified":[true]`},
		{name: "duplicate verification true last", members: emailClaim + `,"email_verified":false,"email_verified":true`},
		{name: "duplicate verification false last", members: emailClaim + `,"email_verified":true,"email_verified":false`},
		{name: "escaped duplicate verification", members: emailClaim + `,"email_verified":true,"email_verifi\u0065d":true`},
		{name: "case alias is not omission", members: emailClaim + `,"Email_Verified":true`},
		// The old verified identity decoder ignores a different-case key; the
		// report policy treats it as ambiguity without changing that decoder.
		{name: "case alias beside exact verification", members: emailClaim + `,"email_verified":true,"EMAIL_VERIFIED":false`, verifiedIdentityEmail: true},
		{name: "duplicate address", members: emailClaim + `,"email":"other@example.test","email_verified":true`},
		{name: "escaped duplicate address", members: emailClaim + `,"em\u0061il":"other@example.test","email_verified":true`},
		{name: "case alias address", members: `"EMAIL":"Report.User@EXAMPLE.TEST","email_verified":true`},
		{name: "address only in wrong field", members: `"preferred_username":"Report.User@EXAMPLE.TEST","email_verified":true`},
		{name: "malformed address", members: `"email":"not an address"`},
		{name: "address includes display name", members: `"email":"Report User <Report.User@EXAMPLE.TEST>"`},
		{name: "address includes padding", members: `"email":" Report.User@EXAMPLE.TEST "`},
		{name: "unrelated and nested members", members: emailClaim + `,"other":{"email_verified":false,"email":"other@example.test"},"hint":1,"hint":2`, reportSource: "oidc_directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Keep the original JSON: a map would silently remove duplicates.
			raw := json.RawMessage(`{` + tc.members + `}`)
			wantAddress := ""
			if tc.reportSource != "" {
				wantAddress = canonical
			}
			if address, source := reportContactClaim(raw); address != wantAddress || source != tc.reportSource {
				t.Fatalf("report contact = (%q, %q), want (%q, %q)", address, source, wantAddress, tc.reportSource)
			}

			var contact oidcDisplayPayload
			if err := json.Unmarshal(raw, &contact); err != nil {
				t.Fatal("valid JSON did not decode as optional identity claims")
			}
			claim := service.pendingEmailClaim(verifiedIdentity{payload: raw, contact: &contact})
			if tc.verifiedIdentityEmail {
				if contact.Email == nil || *contact.Email != "Report.User@EXAMPLE.TEST" || claim == nil || claim.canonical != canonical {
					t.Fatal("the existing verified display or preassignment claim changed")
				}
			} else if contact.Email != nil || contact.EmailVerified != nil || claim != nil {
				t.Fatal("a report-only or rejected address reached display or preassignment")
			}
		})
	}

	t.Run("truncated JSON is not omission", func(t *testing.T) {
		if address, source := reportContactClaim(json.RawMessage(`{` + emailClaim + `,"email_verified":`)); address != "" || source != "" {
			t.Fatal("truncated claims yielded a report contact")
		}
	})
}
