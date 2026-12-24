package localadmin

import "testing"

func TestPrimaryAccountNames(t *testing.T) {
	p := primaryAccount{full: " Example User ", short: "Fixture.User@example.test", lock: true}
	p.normalise()
	if p.full != "Example User" || p.short != "fixture.user" || !p.lock {
		t.Fatal("directory names not prepared for Setup Assistant")
	}
	p = primaryAccount{full: "Example\nUser", short: "1invalid@example.test", lock: true}
	p.normalise()
	if p.full != "" || p.short != "" || p.lock {
		t.Fatal("invalid names would lock the account")
	}
}
