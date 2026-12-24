package adoption

import (
	"errors"
	"testing"
)

func TestObservedVersionWindowIsAnExactSetNotRequestOrCatalogueState(t *testing.T) {
	first, err := observedVersions("formula", []byte(`{"installed":[{"version":"2_1","installedOnRequest":true},{"version":"1","installedOnRequest":false}]}`))
	if err != nil {
		t.Fatal(err)
	}
	same, err := observedVersions("formula", []byte(`{"installed":[{"version":"1","installedOnRequest":true},{"version":"2_1","installedOnRequest":false},{"version":"1","installedOnRequest":false}],"currentVersion":"99"}`))
	if err != nil {
		t.Fatal(err)
	}
	if equal, err := sameVersions(first, same); err != nil || !equal {
		t.Fatalf("same observed set differs: %s/%s %v", first, same, err)
	}
	removedVersion, err := observedVersions("formula", []byte(`{"installed":[{"version":"2_1","installedOnRequest":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if equal, err := sameVersions(first, removedVersion); err != nil || equal {
		t.Fatalf("lost installed version retained window: %v %v", equal, err)
	}
	cask, err := observedVersions("cask", []byte(`{"installedVersion":"1,2","currentVersion":"99"}`))
	if err != nil || string(cask) != `["1,2"]` {
		t.Fatalf("cask observed version=%s %v", cask, err)
	}
	if _, err := observedVersions("formula", []byte(`{"installed":[],"currentVersion":"1"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("catalogue-only facts accepted: %v", err)
	}
}
