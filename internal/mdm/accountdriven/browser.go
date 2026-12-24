package accountdriven

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
	limits "github.com/m7kni/brewmdm-protocol/go/accountdriven"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

const bindingCookie = "__Host-brewmdm-account-driven"

func browserCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: bindingCookie, Value: value, MaxAge: age, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func claimedAccount(raw string) (string, bool) {
	local, domain, found := strings.Cut(raw, "@")
	if !found || local == "" || !strings.Contains(domain, ".") || strings.Contains(domain, "@") {
		return "", false
	}
	for _, ch := range raw {
		if ch < '!' || ch > '~' {
			return "", false
		}
	}
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false
		}
		for _, ch := range label {
			if ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '-' {
				continue
			}
			return "", false
		}
	}
	return strings.ToLower(raw), true
}

func (h *Handler) begin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	query, err := url.ParseQuery(r.URL.RawQuery)
	account, valid := claimedAccount(query.Get("user-identifier"))
	if err != nil || !valid || len(query["user-identifier"]) != 1 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		h.deny(w, r, "start", "verification-failed", http.StatusBadRequest)
		return
	}
	ref, _ := secretDigest(strings.TrimPrefix(r.URL.Path, AuthenticationPath+"/"))
	binding, digest := newSecret()
	id, err := h.start(ctx, ref, digest, account)
	if err != nil {
		h.failure(w, r, "start", err)
		return
	}
	auth, err := h.Provider.Begin(ctx, id, account)
	if err != nil {
		h.failure(w, r, "start", err)
		return
	}
	if auth.URL == "" || auth.BrowserCorrelation == "" || len(auth.URL) > int(limits.AccountDrivenV1RedirectLocationBytes) {
		h.deny(w, r, "start", "unavailable", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, browserCookie(id.String()+"."+binding+"."+auth.BrowserCorrelation, int(limits.AccountDrivenV1CeremonyLifetimeSeconds)))
	w.Header().Set("Location", auth.URL)
	w.WriteHeader(http.StatusSeeOther)
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	reject := func(reason string) { h.deny(w, r, "callback", reason, http.StatusForbidden) }
	cookies := r.CookiesNamed(bindingCookie)
	if len(cookies) != 1 || len(r.RequestURI) > oidc.DefaultLimits().AuthorizationCallbackIngressBytes || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		reject("verification-failed")
		return
	}
	attempt, rest, _ := strings.Cut(cookies[0].Value, ".")
	binding, correlation, _ := strings.Cut(rest, ".")
	id, err := canonicalid.Read(attempt)
	digest, valid := secretDigest(binding)
	if err != nil || !valid || correlation == "" {
		reject("verification-failed")
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	state := query.Get("state")
	if err != nil || state == "" || len(query["state"]) != 1 {
		reject("verification-failed")
		return
	}
	ctx := r.Context()
	http.SetCookie(w, browserCookie("", -1))
	if len(query["error"]) == 1 && query.Get("error") != "" && len(query["code"]) == 0 {
		if err := h.Provider.Cancel(ctx, id, state, correlation); err != nil {
			reject("verification-failed")
			return
		}
		reject("provider-cancelled")
		return
	}
	code := query.Get("code")
	if code == "" || len(query["code"]) != 1 || len(query["error"]) != 0 {
		reject("verification-failed")
		return
	}
	token, tokenHash := newSecret()
	var settlement error
	settled := false
	err = h.Provider.Complete(ctx, id, state, code, correlation, func(tx pgx.Tx, identity oidc.EnrolmentIdentity) error {
		settlement = h.authenticate(ctx, tx, id, digest, tokenHash, identity)
		settled = settlement == nil
		return settlement
	})
	switch {
	case errors.Is(err, oidc.ErrAccountDrivenUnknownUser):
		reject("user-unknown")
	case errors.Is(err, oidc.ErrAccountDrivenInactiveUser):
		reject("user-inactive")
	case settlement != nil:
		h.failure(w, r, "callback", settlement)
	case err != nil || !settled:
		reject("verification-failed")
	default:
		// Apple's custom scheme is the sole publisher of the committed access token.
		// Write the header directly so no HTML body contains the redirect.
		w.Header().Set("Location", "apple-remotemanagement-user-login://authentication-results?access-token="+token)
		w.WriteHeader(http.StatusPermanentRedirect)
	}
}
