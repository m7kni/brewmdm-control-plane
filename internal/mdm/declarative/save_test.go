package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"strings"
)

func TestUnassignProfileRouteLegacyOriginErrors(t *testing.T) {
	t.Parallel()
	databaseErr := errors.New("origin lookup unavailable")
	for _, test := range []struct {
		name   string
		origin string
		err    error
		want   error
	}{
		{name: "missing declaration", err: pgx.ErrNoRows, want: ErrDeclarationNotFound},
		{name: "database failure", err: databaseErr, want: databaseErr},
		{name: "operator origin", origin: "operator", want: ErrProfileRouteDeclarationReserved},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := startDeclarativeEngineHarness(t)
			ctx := t.Context()
			id := seedDeclarativeEngineEnrolment(ctx, t, h)
			realTx, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = realTx.Rollback(ctx) }()
			engine := NewPostgresEngine(h.ApplicationPool(), false)
			tx := &originLookupTx{Tx: realTx, origin: test.origin, err: test.err}
			scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				t.Fatal(err)
			}
			if err := engine.UnassignProfileRouteLegacyTx(ctx, tx, scope, uuid.New(), id); !errors.Is(err, test.want) {
				t.Fatalf("unassign error = %v, want %v", err, test.want)
			}
		})
	}
}

type originLookupTx struct {
	pgx.Tx
	origin string
	err    error
}

func (tx *originLookupTx) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	return tx.Tx.Exec(ctx, query, args...)
}

func (tx *originLookupTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if strings.Contains(query, "SELECT origin") {
		return tx
	}
	return tx.Tx.QueryRow(ctx, query, args...)
}

func (tx *originLookupTx) Scan(dest ...any) error {
	if tx.err == nil {
		*dest[0].(*string) = tx.origin
	}
	return tx.err
}

func TestValidateSaveRejectsControlIdentifierAndDisabledPredicate(t *testing.T) {
	t.Parallel()
	target := schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system"}
	for _, test := range []struct {
		name       string
		identifier string
		payload    map[string]any
	}{
		{name: "control identifier", identifier: "com.example\x7funsafe", payload: map[string]any{"StandardConfigurations": []any{}}},
		{name: "disabled predicate", identifier: "com.example.safe", payload: map[string]any{"Predicate": "TRUEPREDICATE"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateSave("activation", "com.apple.activation.simple", test.identifier, test.payload, target, false); err == nil {
				t.Fatal("validateSave() error = nil, want rejection")
			}
		})
	}
}

func TestValidateSaveAppSettingsNestedRefusal(t *testing.T) {
	t.Parallel()
	target := schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "supervised", Scope: "system"}
	for _, raw := range []string{
		`{"Allowed":{"DeniedBinaries":[{"PathPrefix":"/"}]}}`,
		`{"Allowed":{"AllowedBinaries":[{"SigningID":"com.example.tool"}]}}`,
		`{"Allowed":{"DeniedBinaries":[{"TeamID":"EXAMPLE","Unknown":true}]}}`,
		`{"Allowed":{"DeniedBinaries":[{"TeamID":"EXAMPLE","SigningState":"Unknown"}]}}`,
	} {
		payload, err := decodeDeclarationPayload([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := validateSave("configuration", "com.apple.configuration.app.settings", "com.example.binary-policy", payload, target, false); !errors.Is(err, errDeclarationValidation) {
			t.Errorf("payload %s: error = %v, want declaration validation refusal", raw, err)
		}
	}
}

func TestGenericLegacyDeclarationIsReserved(t *testing.T) {
	t.Parallel()
	engine := &PostgresEngine{}
	_, err := engine.saveTx(t.Context(), nil, SaveRequest{DeclarationType: "com.apple.configuration.legacy", Identifier: "com.example.legacy", Payload: []byte(`{"ProfileURL":"https://assets.example.test/mdm/v1/profiles/x"}`)})
	if !errors.Is(err, ErrProfileRouteDeclarationReserved) {
		t.Fatalf("saveTx() error = %v, want legacy reservation", err)
	}
}

func TestLayerIdentifiersAndReferencesAreReserved(t *testing.T) {
	t.Parallel()
	engine := &PostgresEngine{}
	_, err := engine.saveTxWithOrigin(t.Context(), nil, SaveRequest{DeclarationType: "com.apple.configuration.test", Identifier: "com.brewmdm.layer.pppc", Payload: []byte(`{}`)}, "operator")
	if !errors.Is(err, ErrProfileRouteDeclarationReserved) {
		t.Fatalf("layer identifier reservation: %v", err)
	}
	if !referencesProfileRouteConfiguration("com.apple.activation.simple", map[string]any{"StandardConfigurations": []any{"com.brewmdm.layer.pppc"}}) {
		t.Fatal("layer activation reference was not reserved")
	}
	for _, identifier := range []string{"app.brewmdm.enrollment", "app.brewmdm.enrollment.mdm"} {
		_, err := engine.saveTxWithOrigin(t.Context(), nil, SaveRequest{DeclarationType: "com.apple.configuration.test", Identifier: identifier, Payload: []byte(`{}`)}, "operator")
		if !errors.Is(err, ErrProfileRouteDeclarationReserved) {
			t.Fatalf("enrolment identifier %q reservation: %v", identifier, err)
		}
	}
}

func TestDeriveAssetReferencePayloadRefusesOperatorReference(t *testing.T) {
	t.Parallel()
	id := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	derived, err := DeriveAssetReferencePayload([]byte(`{"Payload":{}}`), "https://assets.example.test", id, "com.apple.asset.data", "text/plain", []byte("asset"))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(derived, &document); err != nil {
		t.Fatal(err)
	}
	reference, ok := document["Reference"].(map[string]any)
	if !ok || reference["DataURL"] != "https://assets.example.test/mdm/v1/assets/11111111-1111-4111-8111-111111111111" || document["Authentication"].(map[string]any)["Type"] != "MDM" {
		t.Fatalf("derived payload = %s", derived)
	}
	if _, err := DeriveAssetReferencePayload([]byte(`{"Reference":{}}`), "https://assets.example.test", id, "com.apple.asset.data", "text/plain", []byte("asset")); !errors.Is(err, errDeclarationValidation) {
		t.Fatalf("operator Reference error = %v, want validation refusal", err)
	}
	for _, origin := range []string{"assets.example.test", "http://assets.example.test", "https://assets.example.test/", "https://ASSETS.example.test", "https://assets.example.test:443", "https://:8443"} {
		if _, err := DeriveAssetReferencePayload([]byte(`{"Payload":{}}`), origin, id, "com.apple.asset.data", "text/plain", []byte("asset")); err == nil {
			t.Fatalf("DeriveAssetReferencePayload accepted origin %q", origin)
		}
	}
}

// A hosted credential Reference names its URL and media type only; ordinary
// hosted data keeps both integrity fields.
func TestDeriveAssetReferencePayloadOmitsCredentialVerifier(t *testing.T) {
	t.Parallel()
	id := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	content := []byte(`{"UserName":"fixture-user","Password":"fixture-password"}`)
	for _, test := range []struct {
		declarationType string
		contentType     string
		integrity       bool
	}{
		{"com.apple.asset.credential.userpassword", "application/json", false},
		{"com.apple.asset.data", "application/json", true},
		{"com.apple.asset.credential.acme", "application/json", false},
		{"com.apple.asset.credential.certificate", "application/pem", false},
	} {
		derived, err := DeriveAssetReferencePayload([]byte(`{}`), "https://assets.example.test", id, test.declarationType, test.contentType, content)
		if err != nil {
			t.Fatal(err)
		}
		var document struct{ Reference map[string]any }
		if err := json.Unmarshal(derived, &document); err != nil {
			t.Fatal(err)
		}
		_, size := document.Reference["Size"]
		_, hash := document.Reference["Hash-SHA-256"]
		if size != test.integrity || hash != test.integrity || document.Reference["ContentType"] != test.contentType || document.Reference["DataURL"] == nil {
			t.Fatalf("%s Reference = %v", test.declarationType, document.Reference)
		}
	}
}

func TestDeriveAssetReferencePayloadRejectsInvalidAsset(t *testing.T) {
	t.Parallel()
	id := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	for _, asset := range []AssetInput{
		{},
		{ContentType: "text/plain", Content: bytes.Repeat([]byte{'x'}, MaximumAssetBytes("com.apple.asset.data", "text/plain")+1)},
		{ContentType: "text/plain\r\nX-Injected: yes", Content: []byte("asset")},
		{ContentType: "invalid", Content: []byte("asset")},
	} {
		if _, err := DeriveAssetReferencePayload([]byte(`{"Payload":{}}`), "https://assets.example.test", id, "com.apple.asset.data", asset.ContentType, asset.Content); err == nil {
			t.Fatalf("DeriveAssetReferencePayload accepted invalid asset %#v", asset)
		}
	}
}
