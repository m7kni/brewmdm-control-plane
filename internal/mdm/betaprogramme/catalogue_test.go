package betaprogramme

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

var catalogueFixtureTime = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

type catalogueSource struct{ coords ade.CredentialCoordinates }

func (s catalogueSource) Coordinates(context.Context) (ade.CredentialCoordinates, error) {
	return s.coords, nil
}

func (s catalogueSource) AccountMetadata(context.Context, ade.CredentialCoordinates) (ade.AccountIdentity, time.Time, error) {
	return ade.AccountIdentity{ServerUUID: "fixture-server"}, catalogueFixtureTime.Add(time.Hour), nil
}

func (s catalogueSource) Load(_ context.Context, c ade.CredentialCoordinates) (*ade.ServerToken, error) {
	if c != s.coords {
		return nil, errors.New("credential scope mismatch")
	}
	return ade.ParseServerToken([]byte(`{"consumer_key":"fixture-key","consumer_secret":"fixture-secret","access_token":"fixture-access","access_secret":"fixture-access-secret","access_token_expiry":"2030-01-01T01:00:00Z"}`), c, catalogueFixtureTime)
}

type catalogueTransport func(*http.Request) (*http.Response, error)

func (f catalogueTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fixtureMaterial struct {
	CatalogueMaterial
	token string
}

type fixtureCatalogue struct {
	binding CatalogueBinding
	id      int64
	state   CatalogueState
	active  map[uuid.UUID]fixtureMaterial
}

func (c *fixtureCatalogue) BeginBetaRefresh(_ context.Context, binding CatalogueBinding) (int64, error) {
	if binding != c.binding {
		return 0, errors.New("wrong connection")
	}
	c.id++
	return c.id, nil
}

func (c *fixtureCatalogue) FinishBetaRefresh(_ context.Context, binding CatalogueBinding, id int64, state CatalogueState, apply func(CatalogueWriter) error) error {
	if binding != c.binding || id != c.id {
		return errors.New("not current")
	}
	if apply != nil {
		if err := apply(c); err != nil {
			return err
		}
	}
	c.state = state
	return nil
}

func (c *fixtureCatalogue) Current(context.Context) ([]CatalogueMaterial, error) {
	out := make([]CatalogueMaterial, 0, len(c.active))
	for _, row := range c.active {
		out = append(out, row.CatalogueMaterial)
	}
	return out, nil
}

func (c *fixtureCatalogue) WithCurrentToken(_ context.Context, id uuid.UUID, use func([]byte) error) error {
	row, ok := c.active[id]
	if !ok {
		return errors.New("no current record")
	}
	return use([]byte(row.token))
}

func (c *fixtureCatalogue) Retire(_ context.Context, id uuid.UUID) error {
	delete(c.active, id)
	return nil
}

func (c *fixtureCatalogue) SealAndInsert(_ context.Context, row CatalogueMaterial, token []byte) error {
	c.active[row.ID] = fixtureMaterial{CatalogueMaterial: row, token: string(token)}
	return nil
}

func TestBetaCatalogueRefreshReconcilesAuthoritativeSnapshots(t *testing.T) {
	version := uuid.New()
	source := catalogueSource{ade.CredentialCoordinates{Reference: ade.TokenCustodyReference, Version: version.String()}}
	store := &fixtureCatalogue{binding: CatalogueBinding{ServerID: "fixture-server", CredentialRevision: version}, active: map[uuid.UUID]fixtureMaterial{}}
	ctx := context.Background()
	refresh := func(status int, document string, expected CatalogueState) {
		t.Helper()
		wire := ade.ClientConfig{UserAgent: "BrewMDM fixture", Now: func() time.Time { return catalogueFixtureTime }, Transport: catalogueTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/session":
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"auth_session_token":"fixture-session"}`))}, nil
			case "/os-beta-enrollment/tokens":
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(document))}, nil
			default:
				return nil, errors.New("unexpected request")
			}
		})}
		got, err := RefreshCatalogue(ctx, source, wire, store)
		if got != expected || store.state != expected || (expected == CatalogueFailed && !errors.Is(err, ErrCatalogueLookup)) || (expected != CatalogueFailed && err != nil) {
			t.Fatalf("refresh outcome = %q, %v; want %q", got, err, expected)
		}
	}
	material := func(os, period, want string) uuid.UUID {
		t.Helper()
		for id, row := range store.active {
			if row.Scope.OS == os && row.Scope.SeedingPeriod == period && row.token == want {
				return id
			}
		}
		t.Fatal("expected scoped material missing")
		return uuid.Nil
	}
	const initial = `{"betaEnrollmentTokens":[{"os":"macOS","title":"Pilot","token":"fixture-mac-old"},{"os":"iOS","title":"Pilot","token":"fixture-phone"}]}`
	refresh(200, initial, CatalogueAvailable)
	mac := material("macOS", "Pilot", "fixture-mac-old")
	phone := material("iOS", "Pilot", "fixture-phone")
	refresh(200, initial, CatalogueAvailable)
	if len(store.active) != 2 || material("macOS", "Pilot", "fixture-mac-old") != mac || material("iOS", "Pilot", "fixture-phone") != phone {
		t.Fatal("identical observation rotated material or crossed platforms")
	}
	refresh(503, `{"error":"fixture-material-echo"}`, CatalogueFailed)
	if len(store.active) != 2 || material("macOS", "Pilot", "fixture-mac-old") != mac || material("iOS", "Pilot", "fixture-phone") != phone {
		t.Fatal("provider failure changed last authoritative material")
	}
	const rotated = `{"betaEnrollmentTokens":[{"os":"OSX","title":"Pilot","token":"fixture-mac-new"}]}`
	refresh(200, rotated, CatalogueAvailable)
	if len(store.active) != 1 || material("macOS", "Pilot", "fixture-mac-new") == mac {
		t.Fatal("rotation must replace the immutable record and retire the withdrawn programme")
	}
	refresh(403, `{"error":"APPLE_SEED_FOR_IT_TURNED_OFF"}`, CatalogueDisabled)
	if len(store.active) != 0 {
		t.Fatal("explicit organisation opt-out did not retire active material")
	}
}
