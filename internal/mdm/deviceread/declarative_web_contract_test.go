package deviceread

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestDeclarativeWebContractNames binds each server JSON key to the strict
// browser parser. New response fields cannot land without a browser decision.
func TestDeclarativeWebContractNames(t *testing.T) {
	source, err := os.ReadFile("../../../web/src/admin-api.ts")
	if err != nil {
		t.Fatal(err)
	}
	for _, contract := range []struct {
		model     any
		validator string
	}{
		{MDMDeclarative{}, "isMDMDeclarative"},
		{MDMDeclarativeChannel{}, "isMDMDeclarativeChannel"},
		{MDMPreSyncRefusal{}, "isMDMPreSyncRefusal"},
		{MDMDeclarativeReceipt{}, "isMDMDeclarativeReceipt"},
		{MDMDeclarativeFact{}, "isMDMDeclarativeFact"},
		{MDMDeclarationState{}, "isMDMDeclarationState"},
	} {
		typ := reflect.TypeOf(contract.model)
		validator := browserValidatorSource(t, string(source), contract.validator)
		for index := 0; index < typ.NumField(); index++ {
			tag, _, _ := strings.Cut(typ.Field(index).Tag.Get("json"), ",")
			if tag == "" || !strings.Contains(validator, "'"+tag+"'") {
				t.Fatalf("%s.%s JSON field %q is absent from browser validator %s", typ.Name(), typ.Field(index).Name, tag, contract.validator)
			}
		}
	}
}

func browserValidatorSource(t *testing.T, source, symbol string) string {
	t.Helper()
	marker := "function " + symbol + "("
	start := strings.Index(source, marker)
	if start < 0 {
		t.Fatalf("strict browser validator %s is absent", symbol)
	}
	remainder := source[start:]
	if next := strings.Index(remainder[len(marker):], "\nfunction "); next >= 0 {
		return remainder[:len(marker)+next]
	}
	return remainder
}
