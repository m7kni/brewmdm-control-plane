package ade

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const appleOrigin = "https://mdmenrollment.apple.com"
const maxResponseBytes = 16 << 20

type credentialCache struct {
	coordinates  CredentialCoordinates
	token        *ServerToken
	sessionToken []byte
}

func (credentialCache) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[ADE cache redacted]") }

type Client struct {
	mu             *sync.Mutex
	cache          credentialCache
	source         TokenSource
	http           *http.Client
	userAgent      string
	now            func() time.Time
	random         io.Reader
	beforeExchange func(context.Context) error
}

// ExchangeGuardDeniedError is a terminal operation-authority denial, not a
// provider failure. The cause is available for typed local classification only.
// Its rendered form never includes authority/database error details.
type ExchangeGuardDeniedError struct {
	cause error
	// Sent: the operation's own request had gone to Apple before the denial, so
	// its answer may be lost. A session request alone does not count.
	Sent bool
}

func (*ExchangeGuardDeniedError) Error() string   { return "ADE operation authority denied" }
func (e *ExchangeGuardDeniedError) Unwrap() error { return e.cause }
func (*ExchangeGuardDeniedError) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ADE operation authority denied")
}
func guardDenied(err error) bool {
	var denied *ExchangeGuardDeniedError
	return errors.As(err, &denied)
}

// deniedAfterSending marks a denial that follows an earlier send of the
// operation's own request. Any other error is unchanged.
func deniedAfterSending(err error) error {
	var denied *ExchangeGuardDeniedError
	if errors.As(err, &denied) {
		denied.Sent = true
	}
	return err
}

func (Client) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[ADE client redacted]") }
func NewClient(cfg ClientConfig, source TokenSource) (*Client, error) {
	if source == nil || !printable(cfg.UserAgent, 512) || cfg.Timeout < 0 {
		return nil, failure("credential-load", "credential-invalid", 0)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Random == nil {
		cfg.Random = rand.Reader
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	transport := cfg.Transport
	if transport == nil {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	return &Client{mu: new(sync.Mutex), source: source, http: &http.Client{Transport: obs.OutboundTransport(transport), Timeout: cfg.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, userAgent: cfg.UserAgent, now: cfg.Now, random: cfg.Random, beforeExchange: cfg.BeforeExchange}, nil
}
func (c *Client) clearCredential() {
	c.cache.token.Clear()
	clear(c.cache.sessionToken)
	c.cache = credentialCache{}
}
func (c *Client) ClearCredential() { c.mu.Lock(); defer c.mu.Unlock(); c.clearCredential() }
func (c *Client) clearSession() {
	clear(c.cache.sessionToken)
	c.cache.sessionToken = nil
}
func credentialRejected(code ADEErrorCode) bool {
	switch code {
	case "ACCESS_DENIED", "T_C_NOT_SIGNED", "credential-unavailable", "credential-invalid", "credential-expired", "credential-version-mismatch", "credential-changed":
		return true
	}
	return false
}
func (c *Client) BindCredential(ctx context.Context, coordinates CredentialCoordinates) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache.token != nil && c.cache.coordinates == coordinates {
		return c.usable("credential-load")
	}
	c.clearCredential()
	if coordinates.Reference == "" || coordinates.Version == "" {
		return failure("credential-load", "credential-unavailable", 0)
	}
	t, err := c.source.Load(ctx, coordinates)
	if err != nil {
		if t != nil {
			t.Clear()
		}
		var e *ADEError
		if errors.As(err, &e) && e != nil {
			return failure("credential-load", e.Code, 0)
		}
		return failure("credential-load", "credential-unavailable", 0)
	}
	if t == nil || t.coordinates != coordinates || len(t.consumerKey) == 0 || len(t.consumerSecret) == 0 || len(t.accessToken) == 0 || len(t.accessSecret) == 0 || t.expiresAt.IsZero() {
		t.Clear()
		return failure("credential-load", "credential-invalid", 0)
	}
	c.cache = credentialCache{coordinates: coordinates, token: t}
	return c.usable("credential-load")
}
func (c *Client) usable(op ADEOperation) error {
	if c.cache.token == nil {
		return failure(op, "credential-unavailable", 0)
	}
	if !c.now().Before(c.cache.token.expiresAt) {
		c.clearCredential()
		return failure(op, "credential-expired", 0)
	}
	return nil
}

// revalidate authenticates the bound generation through its normal source
// immediately before EVERY exchange, including session acquisition and refresh.
// A cached OAuth/session credential is never a fallback for revoked custody.
func (c *Client) revalidate(ctx context.Context, op ADEOperation) error {
	if err := c.usable(op); err != nil {
		return err
	}
	loaded, err := c.source.Load(ctx, c.cache.coordinates)
	if err != nil {
		loaded.Clear()
		c.clearCredential()
		var e *ADEError
		if errors.As(err, &e) && e != nil {
			return failure(op, e.Code, 0)
		}
		return failure(op, "credential-unavailable", 0)
	}
	defer loaded.Clear()
	cached := c.cache.token
	if loaded == nil || loaded.coordinates != c.cache.coordinates || !loaded.expiresAt.Equal(cached.expiresAt) ||
		subtle.ConstantTimeCompare(loaded.consumerKey, cached.consumerKey) != 1 ||
		subtle.ConstantTimeCompare(loaded.consumerSecret, cached.consumerSecret) != 1 ||
		subtle.ConstantTimeCompare(loaded.accessToken, cached.accessToken) != 1 ||
		subtle.ConstantTimeCompare(loaded.accessSecret, cached.accessSecret) != 1 {
		c.clearCredential()
		return failure(op, "credential-changed", 0)
	}
	return c.usable(op)
}

func (c *Client) exchange(ctx context.Context, op ADEOperation, method, path string, body []byte, oauth string) ([]byte, int, error) {
	if ctx.Err() != nil {
		return nil, 0, failure(op, "cancelled", 0)
	}
	if err := c.revalidate(ctx, op); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, appleOrigin+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, failure(op, "invalid-response", 0)
	}
	req.Header.Set("User-Agent", c.userAgent)
	protocol := "10"
	if op == betaProgrammeOperation {
		protocol = "1"
	}
	req.Header.Set("X-Server-Protocol-Version", protocol)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if oauth != "" {
		req.Header.Set("Authorization", oauth)
	} else {
		req.Header.Set("X-ADM-Auth-Session", string(c.cache.sessionToken))
	}
	// Recheck operation authority at the last application-controlled boundary,
	// including session refresh and retried requests. Denial is never retryable.
	if c.beforeExchange != nil {
		if err := c.beforeExchange(ctx); err != nil {
			c.clearCredential()
			return nil, 0, &ExchangeGuardDeniedError{cause: err}
		}
	}
	// No logging/instrumentation or response-body capture is installed at this seam.
	resp, err := c.http.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		code := ADEErrorCode("upstream-unavailable")
		if ctx.Err() != nil {
			code = "cancelled"
		}
		return nil, 0, failure(op, code, 0)
	}
	defer func() { _ = resp.Body.Close() }()
	if rotated := resp.Header.Get("X-ADM-Auth-Session"); rotated != "" {
		if !printable(rotated, 8192) {
			clear(c.cache.sessionToken)
			c.cache.sessionToken = nil
			return nil, resp.StatusCode, c.responseFailure(op, "invalid-response", resp)
		}
		clear(c.cache.sessionToken)
		c.cache.sessionToken = []byte(rotated)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		clear(raw)
		return nil, resp.StatusCode, c.responseFailure(op, "invalid-response", resp)
	}
	// Apple documents this opt-out as the 403 reason. Accept it as the status
	// line's reason phrase or as the whole plain-text body, never a substring.
	if op == betaProgrammeOperation && resp.StatusCode == http.StatusForbidden &&
		(resp.Status == "403 "+string(betaProgrammeDisabled) || string(bytes.TrimSpace(raw)) == string(betaProgrammeDisabled)) {
		clear(raw)
		return nil, resp.StatusCode, c.responseFailure(op, betaProgrammeDisabled, resp)
	}
	if retryableStatus(resp.StatusCode) {
		code := upstreamCode(raw)
		clear(raw)
		return nil, resp.StatusCode, c.responseFailure(op, code, resp)
	}
	return raw, resp.StatusCode, nil
}

func (c *Client) responseFailure(op ADEOperation, code ADEErrorCode, resp *http.Response) *ADEError {
	err := failure(op, code, resp.StatusCode)
	if retryableStatus(resp.StatusCode) {
		err.retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), c.now())
	}
	return err
}

func retryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

func parseRetryAfter(header string, now time.Time) time.Duration {
	header = strings.TrimSpace(header)
	if at, err := http.ParseTime(header); err == nil {
		return max(0, at.Sub(now))
	}
	seconds, err := strconv.ParseInt(header, 10, 64)
	if seconds > math.MaxInt64/int64(time.Second) {
		return time.Duration(math.MaxInt64)
	}
	if err != nil || seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}
func upstreamCode(raw []byte) ADEErrorCode {
	obj, err := object(raw)
	if err != nil {
		return "upstream-rejected"
	}
	var code string
	if json.Unmarshal(obj["error"], &code) != nil {
		return "upstream-rejected"
	}
	return safeCode(ADEErrorCode(code))
}

// exchangeCode preserves only an allowlisted classification, never a raw cause.
// Callers classify known auth statuses BEFORE reacting to transfer/header errors:
// a failed response body cannot undo authority already denied by its status.
func exchangeCode(raw []byte, err error) ADEErrorCode {
	if err != nil {
		var e *ADEError
		if errors.As(err, &e) && e != nil {
			return safeCode(e.Code)
		}
		return "upstream-unavailable"
	}
	return upstreamCode(raw)
}
func (c *Client) session(ctx context.Context) error {
	if err := c.usable("session"); err != nil {
		return err
	}
	auth, err := c.authorization()
	if err != nil {
		c.clearCredential()
		return err
	}
	raw, status, err := c.exchange(ctx, "session", http.MethodGet, "/session", nil, auth)
	defer clear(raw)
	if guardDenied(err) {
		return err
	}
	code := exchangeCode(raw, err)
	if status == http.StatusUnauthorized || status == http.StatusForbidden || credentialRejected(code) {
		c.clearCredential()
		return failure("session", code, status)
	}
	if err != nil {
		// Unknown-status transport failures and malformed non-denial responses
		// disqualify only the session, not an otherwise valid bound credential.
		c.clearSession()
		return err
	}
	if status != http.StatusOK {
		c.clearSession()
		return failure("session", code, status)
	}
	obj, err := object(raw)
	if err != nil {
		c.clearSession()
		return failure("session", "invalid-response", status)
	}
	var token string
	if json.Unmarshal(obj["auth_session_token"], &token) != nil || !printable(token, 8192) {
		c.clearSession()
		return failure("session", "invalid-response", status)
	}
	// A rotated header takes precedence over the initial session document.
	if len(c.cache.sessionToken) == 0 {
		c.cache.sessionToken = []byte(token)
	}
	return nil
}
func (c *Client) request(ctx context.Context, op ADEOperation, method, path string, body []byte) ([]byte, error) {
	if err := c.usable(op); err != nil {
		return nil, err
	}
	if len(c.cache.sessionToken) == 0 {
		if err := c.session(ctx); err != nil {
			return nil, err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		raw, status, err := c.exchange(ctx, op, method, path, body, "")
		if guardDenied(err) {
			clear(raw)
			if attempt > 0 {
				err = deniedAfterSending(err)
			}
			return nil, err
		}
		code := exchangeCode(raw, err)
		// API 403 and explicit credential rejection are terminal, even when
		// headers/body could not be processed. API 401 is distinct: a missing
		// usable error document still permits exactly one session refresh.
		if status == http.StatusForbidden || credentialRejected(code) {
			clear(raw)
			c.clearCredential()
			return nil, failure(op, code, status)
		}
		if status == http.StatusUnauthorized {
			clear(raw)
			c.clearSession()
			if attempt == 0 && (code == "upstream-rejected" || (err != nil && code == "invalid-response")) {
				if err := c.session(ctx); err != nil {
					return nil, deniedAfterSending(err)
				}
				continue
			}
			c.clearCredential()
			return nil, failure(op, code, status)
		}
		if err != nil {
			clear(raw)
			if status != http.StatusTooManyRequests || code == "invalid-response" {
				c.clearSession()
			}
			return nil, err
		}
		if status == http.StatusOK {
			return raw, nil
		}
		clear(raw)
		if status >= http.StatusInternalServerError {
			c.clearSession()
		}
		return nil, failure(op, code, status)
	}
	return nil, failure(op, "upstream-rejected", 0)
}
func cursorValid(cursor string) bool { return printable(cursor, 4096) }
func (c *Client) page(ctx context.Context, cursor string, incremental bool) (DevicePage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	op := ADEOperation("fetch-devices")
	path := "/server/devices"
	if incremental {
		op = "sync-devices"
		path = "/devices/sync"
	}
	if (cursor != "" && !cursorValid(cursor)) || (incremental && cursor == "") {
		return DevicePage{}, failure(op, "cursor-invalid", 0)
	}
	payload := struct {
		Cursor string `json:"cursor,omitempty"`
		Limit  int    `json:"limit"`
	}{cursor, 1000}
	body, _ := json.Marshal(payload)
	defer clear(body)
	raw, err := c.request(ctx, op, http.MethodPost, path, body)
	defer clear(raw)
	if err != nil {
		return DevicePage{}, err
	}
	page, err := decodePage(raw, incremental)
	if err != nil {
		return DevicePage{}, failure(op, "invalid-response", 0)
	}
	return page, nil
}

// Snapshot gives persistence code a detached copy of the validated page. Callers
// must not log the returned cursor or device records.
func (p DevicePage) Snapshot() ([]Device, string, time.Time, bool) {
	devices := make([]Device, len(p.devices))
	for i, d := range p.devices {
		d.DeviceFamily = detached(d.DeviceFamily)
		d.Model = detached(d.Model)
		d.OS = detached(d.OS)
		d.DeviceAssignedDate = detached(d.DeviceAssignedDate)
		d.OpType = detached(d.OpType)
		d.OpDate = detached(d.OpDate)
		d.ProfileUUID = detached(d.ProfileUUID)
		d.ProfileStatus = detached(d.ProfileStatus)
		d.ProfileAssignTime = detached(d.ProfileAssignTime)
		d.ProfilePushTime = detached(d.ProfilePushTime)
		d.MDMMigrationDeadline = detached(d.MDMMigrationDeadline)
		devices[i] = d
	}
	return devices, p.cursor, p.fetchedUntil, p.moreToFollow
}
func detached[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func (c *Client) FetchDevices(ctx context.Context, cursor string) (DevicePage, error) {
	return c.page(ctx, cursor, false)
}
func (c *Client) SyncDevices(ctx context.Context, cursor string) (DevicePage, error) {
	return c.page(ctx, cursor, true)
}

// ProfileIdentifierMaxBytes is the ADE profile identifier limit, including for opaque IDs.
const ProfileIdentifierMaxBytes = 255

// ValidProfileIdentifier reports whether id is a non-empty printable ASCII ADE profile identifier.
func ValidProfileIdentifier(id string) bool { return printable(id, ProfileIdentifierMaxBytes) }

func (c *Client) DefineProfile(ctx context.Context, p ProfileDefinition) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !validProfile(p) {
		return "", failure("define-profile", "invalid-response", 0)
	}
	body, _ := json.Marshal(p)
	defer clear(body)
	raw, err := c.request(ctx, "define-profile", http.MethodPost, "/profile", body)
	defer clear(raw)
	if err != nil {
		return "", err
	}
	obj, err := object(raw)
	var id string
	if err != nil || json.Unmarshal(obj["profile_uuid"], &id) != nil || !ValidProfileIdentifier(id) {
		return "", failure("define-profile", "invalid-response", 0)
	}
	return id, nil
}
func (c *Client) FetchProfile(ctx context.Context, id string) (ProfileDefinition, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !ValidProfileIdentifier(id) {
		return ProfileDefinition{}, failure("fetch-profile", "invalid-response", 0)
	}
	raw, err := c.request(ctx, "fetch-profile", http.MethodGet, "/profile?profile_uuid="+url.QueryEscape(id), nil)
	defer clear(raw)
	if err != nil {
		return ProfileDefinition{}, err
	}
	if _, err = object(raw); err != nil {
		return ProfileDefinition{}, failure("fetch-profile", "invalid-response", 0)
	}
	var p ProfileDefinition
	if json.Unmarshal(raw, &p) != nil || !validProfile(p) {
		return ProfileDefinition{}, failure("fetch-profile", "invalid-response", 0)
	}
	return p, nil
}
func (c *Client) AssignProfile(ctx context.Context, id string, serials []string) (AssignmentResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !ValidProfileIdentifier(id) || len(serials) == 0 || len(serials) > 1000 {
		return AssignmentResponse{}, failure("assign-profile", "invalid-response", 0)
	}
	requested := make(map[string]bool, len(serials))
	for _, s := range serials {
		if !printable(s, 127) || requested[s] {
			return AssignmentResponse{}, failure("assign-profile", "invalid-response", 0)
		}
		requested[s] = true
	}
	body, _ := json.Marshal(struct {
		ProfileUUID string   `json:"profile_uuid"`
		Devices     []string `json:"devices"`
	}{id, serials})
	defer clear(body)
	raw, err := c.request(ctx, "assign-profile", http.MethodPut, "/profile/devices", body)
	defer clear(raw)
	if err != nil {
		return AssignmentResponse{}, err
	}
	out, err := decodeAssignment(raw, id, requested)
	if err != nil {
		return AssignmentResponse{}, failure("assign-profile", "invalid-response", 0)
	}
	return out, nil
}
