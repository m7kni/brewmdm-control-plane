package inventory

import (
	"fmt"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func replyWithList(t *testing.T, key string, items []any) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{key: items})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func factsEndingIn(facts []Fact, suffix string) int {
	count := 0
	for _, fact := range facts {
		if strings.HasSuffix(fact.Path, suffix) {
			count++
		}
	}
	return count
}

// #4545 AC2: no inventory list has its own item or fact cap.
func TestInventoryListsHaveNoItemCap(t *testing.T) {
	const count = 3000
	items := func(build func(int) map[string]any) []any {
		list := make([]any, count)
		for index := range list {
			list[index] = build(index)
		}
		return list
	}
	apps := items(func(index int) map[string]any {
		return map[string]any{"Identifier": fmt.Sprintf("com.example.app%d", index), "Name": "App", "Version": "1"}
	})
	t.Run("Mac apps", func(t *testing.T) {
		facts, err := ProjectForTarget("InstalledApplicationList", replyWithList(t, "InstalledApplicationList", apps), macInventoryTarget())
		if err != nil || factsEndingIn(facts, "/Identifier") != count {
			t.Fatalf("kept %d of %d apps: %v", factsEndingIn(facts, "/Identifier"), count, err)
		}
	})
	t.Run("iPhone apps", func(t *testing.T) {
		facts, err := ProjectForTarget("InstalledApplicationList", replyWithList(t, "InstalledApplicationList", apps), iosInventoryTarget())
		if err != nil {
			t.Fatal(err)
		}
		if document := storedApplications(t, facts); document.State != "reported" || len(document.Items) != count {
			t.Fatalf("stored %s list with %d of %d apps", document.State, len(document.Items), count)
		}
	})
	t.Run("profiles and their payloads", func(t *testing.T) {
		profiles := items(func(index int) map[string]any {
			return map[string]any{"PayloadIdentifier": fmt.Sprintf("com.example.profile%d", index), "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.example"}}}
		})
		payloads := items(func(int) map[string]any { return map[string]any{"PayloadType": "com.apple.example"} })
		profiles[0].(map[string]any)["PayloadContent"] = payloads
		facts, err := ProjectForTarget("ProfileList", replyWithList(t, "ProfileList", profiles), macInventoryTarget())
		if err != nil || factsEndingIn(facts, "/PayloadIdentifier") != count || factsEndingIn(facts, "/PayloadType") != 2*count-1 {
			t.Fatalf("kept %d of %d profiles and %d payloads: %v", factsEndingIn(facts, "/PayloadIdentifier"), count, factsEndingIn(facts, "/PayloadType"), err)
		}
	})
	t.Run("certificates", func(t *testing.T) {
		raw := replyWithList(t, "CertificateList", items(func(int) map[string]any {
			return map[string]any{"CommonName": "c", "IsIdentity": false, "Data": []byte{1}}
		}))
		certificates, observed, ok := ParseCertificateList(raw)
		facts, err := ProjectForTarget("CertificateList", raw, macInventoryTarget())
		if err != nil || !ok || observed != count || len(certificates) != count || factsEndingIn(facts, "/CommonName") != count {
			t.Fatalf("kept %d certificates and %d names of %d: %v", len(certificates), factsEndingIn(facts, "/CommonName"), count, err)
		}
	})
	t.Run("users", func(t *testing.T) {
		raw := replyWithList(t, "Users", items(func(index int) map[string]any { return map[string]any{"UserName": fmt.Sprintf("user%d", index)} }))
		facts, err := ProjectForTarget("UserList", raw, macInventoryTarget())
		if err != nil || factsEndingIn(facts, "/UserName") != count {
			t.Fatalf("kept %d of %d users: %v", factsEndingIn(facts, "/UserName"), count, err)
		}
	})
}
