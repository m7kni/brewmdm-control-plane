package quota

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

// The controller spends the bucket an earlier release stored, so an upgrade
// neither refills nor splits the budget.
func TestOIDCAdmissionControllerSpendsTheStoredBudget(t *testing.T) {
	t.Parallel()
	harness := startQuotaHTTPAdapterSchema(t)
	ctx := context.Background()
	controller, err := NewOIDCAdmissionController()
	if err != nil {
		t.Fatal(err)
	}
	// A refill anchor in the future keeps the bucket from refilling in the test.
	if _, err := harness.ApplicationPool().Exec(ctx, "INSERT INTO admission_global_quota_buckets (bucket_name, available_tokens, refilled_at, cooldown_until) VALUES ($1, 2, clock_timestamp() + interval '1 hour', clock_timestamp() - interval '1 second')", string(BucketOIDCAuthorizationStartGlobal)); err != nil {
		t.Fatal(err)
	}
	for index, want := range []error{nil, nil, ErrExhausted} {
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return controller.AdmitOIDCAuthorizationStart(ctx, tx) }); !errors.Is(err, want) {
			t.Fatalf("admission %d = %v, want %v", index, err, want)
		}
	}
	var buckets, available int64
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT count(*), sum(available_tokens) FROM admission_global_quota_buckets").Scan(&buckets, &available); err != nil {
		t.Fatal(err)
	}
	if buckets != 1 || available != 0 {
		t.Fatalf("%d buckets hold %d tokens, want the one bucket spent", buckets, available)
	}
}

func TestOIDCAuthorizationStartPolicyUsesExactGeneratedLimits(t *testing.T) {
	t.Parallel()
	want := BucketPolicy{
		Burst:       wave4auth.OIDCV1AuthorizationStartGlobalBurst,
		RefillEvery: time.Duration(wave4auth.OIDCV1AuthorizationStartGlobalRefillMilliseconds) * time.Millisecond,
	}
	if got := OIDCAuthorizationStartPolicy(); got != want {
		t.Fatalf("OIDCAuthorizationStartPolicy() = %#v, want exact generated binding %#v", got, want)
	}
}

func TestOIDCAdmissionControllerFailsClosed(t *testing.T) {
	t.Parallel()
	for name, controller := range map[string]*OIDCAdmissionController{"nil": nil, "unbuilt": {}} {
		if err := controller.AdmitOIDCAuthorizationStart(context.Background(), nil); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s controller = %v, want unavailable", name, err)
		}
	}
	controller, err := NewOIDCAdmissionController()
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.AdmitOIDCAuthorizationStart(context.Background(), nil); !errors.Is(err, ErrUnavailable) {
		t.Errorf("admission without a transaction = %v, want unavailable", err)
	}
}

func TestAdmissionQuotaStatusHasNoRetiredSurface(t *testing.T) {
	harness := startQuotaHTTPAdapterSchema(t)
	ctx := context.Background()
	session := seedQuotaHTTPAdapterOwner(ctx, t, harness)
	for _, bucket := range []BucketName{BucketTenantEmailLoginRequestGlobal, BucketOIDCAuthorizationStartGlobal} {
		if _, err := harness.ApplicationPool().Exec(ctx, "INSERT INTO admission_global_quota_buckets (bucket_name, available_tokens, refilled_at, cooldown_until) VALUES ($1, 0, clock_timestamp() + interval '1 hour', clock_timestamp() - interval '1 second')", string(bucket)); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := NewPostgresAdmissionQuotaStatusReader(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	view, err := reader.AdmissionQuotaStatus(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Items) != 1 || view.Items[0].Surface != AdmissionQuotaSurfaceOIDCAuthorization || view.Items[0].State != AdmissionQuotaStateLimited || len(view.Usage) != len(accountQuotaScopes) {
		t.Fatalf("status = %+v, want the limited OIDC surface and every usage scope", view)
	}
}

// The handler serves the closed set and refuses a reader's view of any other
// surface, the retired sign-in surfaces included.
func TestAdmissionQuotaHTTPServesOnlyTheClosedSurfaceSet(t *testing.T) {
	t.Parallel()
	sessionToken, csrfToken := quotaHTTPTestCredentials()
	served := AdmissionQuotaStatus{Surface: AdmissionQuotaSurfaceOIDCAuthorization, State: AdmissionQuotaStateAvailable}
	retired := make([]AdmissionQuotaStatus, 0, 3)
	for _, surface := range []AdmissionQuotaSurface{"magic-link-request", "magic-link-confirmation", "invitation-acceptance"} {
		retired = append(retired, AdmissionQuotaStatus{Surface: surface, State: AdmissionQuotaStateAvailable})
	}
	for name, test := range map[string]struct {
		items []AdmissionQuotaStatus
		code  int
		body  string
	}{
		"the served surface":     {[]AdmissionQuotaStatus{served}, http.StatusOK, `{"items":[{"surface":"oidc-authorization","state":"available","retryAt":null}]}` + "\n"},
		"with retired surfaces":  {append([]AdmissionQuotaStatus{served}, retired...), http.StatusServiceUnavailable, ""},
		"only retired surfaces":  {retired, http.StatusServiceUnavailable, ""},
		"one retired surface":    {retired[:1], http.StatusServiceUnavailable, ""},
		"the same surface twice": {[]AdmissionQuotaStatus{served, served}, http.StatusServiceUnavailable, ""},
		"nothing":                {nil, http.StatusServiceUnavailable, ""},
	} {
		handler, err := NewHTTPHandler(HTTPConfig{
			Sessions: quotaSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return quotaHTTPTestSession(), nil
			}),
			OwnerAuthorizer: quotaOwnerAuthorizerFunc(func(context.Context, auth.Session) (bool, error) { return true, nil }),
			Status: quotaStatusReaderFunc(func(context.Context, auth.Session) (AdmissionQuotaStatusView, error) {
				return AdmissionQuotaStatusView{Items: test.items}, nil
			}),
			ExpectedOrigin: quotaHTTPTestOrigin,
		})
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		handler.GetAdmissionQuotas(response, quotaHTTPTestRequest(http.MethodGet, sessionToken, csrfToken))
		if response.Code != test.code || test.body != "" && response.Body.String() != test.body {
			t.Errorf("%s = %d %s, want %d %s", name, response.Code, response.Body, test.code, test.body)
		}
	}
}
