// Package adesync persists validated ADE observations. It confers no enrollment
// authority, serves no enrollment endpoint, and never supplies file token sources.
package adesync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

var ErrInvalid = errors.New("ADE sync input invalid")

// ErrNonRemovableUnsupervised is the closed refusal for a profile Apple would
// reject: is_mdm_removable false is accepted only with is_supervised true.
var ErrNonRemovableUnsupervised = fmt.Errorf("%w: is_mdm_removable false requires is_supervised true", ErrInvalid)
var ErrUnavailable = errors.New("ADE sync storage unavailable")
var ErrPageBound = errors.New("ADE sync page bound or cursor progress invalid")
var errSyncStateChanged = errors.New("ADE sync state changed during fetch")

const operationTimeout = 5 * time.Minute
const maxPages = 1000
const maxAssignAttempts = 3
const maxRetryDelay = 60 * time.Second
const maxSyncStateRestarts = 8
const failedAttemptTimeout = 5 * time.Second

type Binding struct{ ServerID, CredentialVersion string }

func (Binding) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[ADE sync binding redacted]") }

type Cursor struct {
	Value      string
	ObservedAt time.Time
}

func (Cursor) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[ADE cursor redacted]") }

type Target struct {
	Platform     string
	Major, Minor int
}
type Store interface {
	BeginSync(context.Context, Binding) (SyncTransaction, error)
	PutProfile(context.Context, Binding, string, Target, ade.ProfileDefinition) error
	CheckAssignment(context.Context, Binding, string, []string) error
	SaveAssignment(context.Context, Binding, string, map[string]string, int) error
}
type SyncTransaction interface {
	Cursor() Cursor
	LastFullSync() time.Time
	Reset(context.Context) error
	Apply(context.Context, []ade.Device, time.Time) error
	ReadbackRows() int64
	Commit(context.Context, Cursor) error
	Close(context.Context)
}
type syncPage struct {
	devices []ade.Device
	until   time.Time
}
type preparedSync struct {
	binding           Binding
	exists            bool
	credentialVersion string
	cursorValue       *string
	cursorObservedAt  *time.Time
	receiptID         *string
	baselineID        *string
	cursor            Cursor
	lastFullSync      time.Time
	startedAt         time.Time
}

// detachedSyncStore lets production PostgreSQL sync read state in a short
// transaction, fetch Apple pages off-lock, and commit atomically under the
// exclusive sync-state gate only if cursor and credential stayed unchanged.
type detachedSyncStore interface {
	prepareSync(context.Context, Binding) (preparedSync, error)
	commitSync(context.Context, preparedSync, bool, []syncPage, Cursor) (int64, error)
	recordFailedSyncAttempt(context.Context, Binding) error
}
type Service struct {
	failureReporter *ScheduleRunner
	api             ade.API
	store           Store
	binding         Binding
	origin          string
	contact         func(context.Context) (ContactDefaults, error)
	now             func() time.Time
	wait            func(context.Context, time.Duration) error
	syncLimits      adminapi.ADESyncLimits
}

// ContactDefaults is the employee support contact a new profile takes for a
// field its definition leaves out. An empty value is no default. Apple's
// profile has no organisation name, help desk name or link field, and its
// department is a department or location name, so none of those appear here.
type ContactDefaults struct{ SupportEmailAddress, SupportPhoneNumber string }

// ContactFields are the profile keys ContactDefaults may fill.
var ContactFields = [...]string{"support_email_address", "support_phone_number"}

// WithContactDefaults sets where DefaultContact reads its defaults.
func (s *Service) WithContactDefaults(source func(context.Context) (ContactDefaults, error)) *Service {
	s.contact = source
	return s
}

// DefaultContact fills the contact fields named in omitted, which the caller's
// definition does not mention, and answers the names of those it filled. A
// field the definition states, empty or null included, is left as it is. It
// changes a definition that is about to be published, never a published one.
func (s *Service) DefaultContact(ctx context.Context, p *ade.ProfileDefinition, omitted []string) ([]string, error) {
	if s.contact == nil || len(omitted) == 0 {
		return nil, nil
	}
	defaults, err := s.contact(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	var filled []string
	for _, field := range omitted {
		target, value := &p.SupportEmailAddress, defaults.SupportEmailAddress
		switch field {
		case "support_email_address":
		case "support_phone_number":
			target, value = &p.SupportPhoneNumber, defaults.SupportPhoneNumber
		default:
			return nil, ErrInvalid
		}
		if *target == nil && value != "" {
			*target = &value
			filled = append(filled, field)
		}
	}
	return filled, nil
}

func New(api ade.API, store Store, binding Binding, origin string) (*Service, error) {
	u, err := url.Parse(origin)
	if api == nil || store == nil || !validBinding(binding) || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.TrimSpace(origin) != origin || u.String() != origin {
		return nil, ErrInvalid
	}
	limits, err := adminapi.ADESyncLimitsV1()
	if err != nil {
		return nil, ErrInvalid
	}
	return &Service{api: api, store: store, binding: binding, origin: origin, now: time.Now, wait: wait, syncLimits: limits}, nil
}
func validBinding(b Binding) bool { return ascii(b.ServerID, 255) && ascii(b.CredentialVersion, 255) }
func ascii(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for _, c := range s {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}
func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func cursorRejected(err error) bool {
	var e *ade.ADEError
	if !errors.As(err, &e) || e == nil || e.Retryable() {
		return false
	}
	switch e.Code {
	case "EXPIRED_CURSOR", "INVALID_CURSOR", "cursor-invalid":
		return true
	case "CURSOR_REQUIRED":
		return e.Operation == "sync-devices" && e.HTTPStatus == http.StatusBadRequest
	default:
		return false
	}
}

// SyncSummary contains only bounded counts and run metadata, never device
// records, custody identifiers or the private checkpoint.
type SyncSummary struct {
	Mode                string  `json:"mode"`
	CursorResetRetry    bool    `json:"cursor_reset_retry"`
	Pages               int     `json:"pages"`
	DevicesSeen         int     `json:"devices_seen"`
	ReadbackRowsWritten int64   `json:"readback_rows_written"`
	DurationSeconds     float64 `json:"duration_seconds"`
}

// Sync commits a complete run and checkpoint together. Expiry or invalidation
// rolls back ALL pages from the failed run before one automatic full refetch.
// A full fetch replaces the server's current projection, not its operation log.
func (s *Service) Sync(ctx context.Context) error {
	_, err := s.SyncWithSummary(ctx)
	return err
}

// SyncWithSummary reports counts for the committed attempt and duration for the whole run.
func (s *Service) SyncWithSummary(ctx context.Context) (SyncSummary, error) {
	return s.syncWithSummary(ctx, false, 0)
}

// FullSyncWithSummary starts a new snapshot without using the previous checkpoint.
func (s *Service) FullSyncWithSummary(ctx context.Context) (SyncSummary, error) {
	return s.syncWithSummary(ctx, true, 0)
}

// PeriodicSyncWithSummary reconciles against a full snapshot once the last
// committed baseline for this credential reaches the requested age.
func (s *Service) PeriodicSyncWithSummary(ctx context.Context, fullInterval time.Duration) (SyncSummary, error) {
	if fullInterval <= 0 {
		return SyncSummary{}, ErrInvalid
	}
	return s.syncWithSummary(ctx, false, fullInterval)
}

func (s *Service) syncWithSummary(ctx context.Context, forceFull bool, fullInterval time.Duration) (summary SyncSummary, result error) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	ctx, end := obs.StartStep(ctx, obs.SurfaceADE, obs.StepADESync)
	defer end()
	defer func() {
		summary.DurationSeconds = time.Since(started).Seconds()
		span := trace.SpanFromContext(ctx)
		span.SetAttributes(attribute.String("brewmdm.ade.sync.mode", summary.Mode), attribute.Bool("brewmdm.ade.sync.cursor_reset_retry", summary.CursorResetRetry), attribute.Int("brewmdm.ade.sync.pages", summary.Pages), attribute.Int("brewmdm.ade.sync.devices_seen", summary.DevicesSeen), attribute.Int64("brewmdm.ade.sync.readback_rows_written", summary.ReadbackRowsWritten), attribute.Float64("brewmdm.ade.sync.duration_seconds", summary.DurationSeconds))
		if result != nil {
			if s.failureReporter != nil && !Cancelled(ctx) {
				alarmCtx, alarmCancel := context.WithTimeout(context.WithoutCancel(ctx), operationTimeout)
				if s.failureReporter.ReportFailure(alarmCtx, s.binding) != nil {
					obs.RecordADEFailure(ctx, obs.StepADESync, obs.CauseADEStorageUnavailable, 0)
				}
				alarmCancel()
			}
			span.SetStatus(codes.Error, "")
			// Provider failures were recorded exactly once on the actual page. Local
			// storage/pagination failures belong to the run, without private SQL causes.
			var provider *ade.ADEError
			if !errors.As(result, &provider) {
				cause := obs.CauseADEStorageUnavailable
				if errors.Is(result, ErrPageBound) {
					cause = obs.CauseADEPageBound
				}
				obs.RecordADEFailure(ctx, obs.StepADESync, cause, 0)
			}
		}
	}()
	backoff := pageBackoff{
		remaining: s.syncLimits.PageRetryCount,
		next:      time.Duration(s.syncLimits.PageRetryBaseSeconds) * time.Second,
		maximum:   time.Duration(s.syncLimits.PageRetryMaximumSeconds) * time.Second,
	}
	if detached, ok := s.store.(detachedSyncStore); ok {
		startedSync := false
		for attempt := 0; attempt < 2; attempt++ {
			summary.Pages = 0
			summary.DevicesSeen = 0
			summary.ReadbackRowsWritten = 0
			var prepared bool
			result, prepared = s.syncOnceDetached(ctx, detached, forceFull || attempt == 1, fullInterval, &summary, &backoff)
			startedSync = startedSync || prepared
			if attempt == 0 && summary.Mode == "incremental" && cursorRejected(result) {
				summary.CursorResetRetry = true
				continue
			}
			if result != nil && startedSync && !Cancelled(ctx) {
				failCtx, failCancel := context.WithTimeout(context.WithoutCancel(ctx), failedAttemptTimeout)
				_ = detached.recordFailedSyncAttempt(failCtx, s.binding)
				failCancel()
			}
			return summary, result
		}
		return summary, ErrPageBound
	}
	for attempt := 0; attempt < 2; attempt++ {
		summary.Pages = 0
		summary.DevicesSeen = 0
		summary.ReadbackRowsWritten = 0
		result = s.syncOnce(ctx, forceFull || attempt == 1, fullInterval, &summary, &backoff)
		if attempt == 0 && summary.Mode == "incremental" && cursorRejected(result) {
			summary.CursorResetRetry = true
			continue
		}
		return summary, result
	}
	return summary, ErrPageBound
}
func (s *Service) isIncremental(forceFull bool, fullInterval time.Duration, checkpoint Cursor, lastFull time.Time) bool {
	// The node's own clock against times another node may have stored. Skew
	// moves a full sync earlier or later by the same amount, against intervals
	// of hours and days, and a stored time ahead of this clock forces one.
	now := s.now().UTC()
	fullDue := fullInterval > 0 && (lastFull.IsZero() || lastFull.After(now) || now.Sub(lastFull) >= fullInterval)
	maxCursorAge := time.Duration(s.syncLimits.CursorMaxAgeDays) * 24 * time.Hour
	return !forceFull && !fullDue && checkpoint.Value != "" && !checkpoint.ObservedAt.IsZero() && !checkpoint.ObservedAt.After(now) && now.Sub(checkpoint.ObservedAt) < maxCursorAge
}
func (s *Service) syncOnceDetached(ctx context.Context, store detachedSyncStore, forceFull bool, fullInterval time.Duration, summary *SyncSummary, backoff *pageBackoff) (error, bool) {
	started := false
	for restart := 0; restart < maxSyncStateRestarts; restart++ {
		summary.Pages = 0
		summary.DevicesSeen = 0
		summary.ReadbackRowsWritten = 0
		state, err := store.prepareSync(ctx, s.binding)
		if err != nil {
			return ErrUnavailable, started
		}
		started = true
		incremental := s.isIncremental(forceFull, fullInterval, state.cursor, state.lastFullSync)
		summary.Mode = "full"
		if incremental {
			summary.Mode = "incremental"
		}
		cursor := state.cursor.Value
		if !incremental {
			cursor = ""
		}
		seen := map[string]bool{}
		if cursor != "" {
			seen[cursor] = true
		}
		var pages []syncPage
		var finalCursor Cursor
		completed := false
		for n := 0; n < maxPages; n++ {
			step := obs.StepADEFetchDevices
			if incremental {
				step = obs.StepADESyncDevices
			}
			fetchPage := s.api.FetchDevices
			if incremental {
				fetchPage = s.api.SyncDevices
			}
			p, err := s.readPage(ctx, step, fetchPage, cursor, backoff)
			if err != nil {
				return err, started
			}
			summary.Pages++
			devices, next, until, more := p.Snapshot()
			pages = append(pages, syncPage{devices: devices, until: until})
			summary.DevicesSeen += len(devices)
			// The final sync cursor may be unchanged for an empty incremental response;
			// repeated cursors are forbidden only when a continuation is required.
			if !more {
				finalCursor = Cursor{Value: next, ObservedAt: s.now().UTC()}
				completed = true
				break
			}
			if seen[next] {
				return ErrPageBound, started
			}
			seen[next] = true
			cursor = next
		}
		if !completed {
			return ErrPageBound, started
		}
		readbacks, err := store.commitSync(ctx, state, !incremental, pages, finalCursor)
		if errors.Is(err, errSyncStateChanged) {
			pages = nil
			continue
		}
		if err != nil {
			return ErrUnavailable, started
		}
		summary.ReadbackRowsWritten = readbacks
		return nil, started
	}
	return ErrUnavailable, started
}
func (s *Service) syncOnce(ctx context.Context, forceFull bool, fullInterval time.Duration, summary *SyncSummary, backoff *pageBackoff) error {
	tx, err := s.store.BeginSync(ctx, s.binding)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Close(ctx)
	checkpoint := tx.Cursor()
	incremental := s.isIncremental(forceFull, fullInterval, checkpoint, tx.LastFullSync())
	summary.Mode = "full"
	if incremental {
		summary.Mode = "incremental"
	}
	cursor := checkpoint.Value
	if !incremental {
		cursor = ""
		if tx.Reset(ctx) != nil {
			return ErrUnavailable
		}
	}
	seen := map[string]bool{}
	if cursor != "" {
		seen[cursor] = true
	}
	for n := 0; n < maxPages; n++ {
		step := obs.StepADEFetchDevices
		if incremental {
			step = obs.StepADESyncDevices
		}
		fetchPage := s.api.FetchDevices
		if incremental {
			fetchPage = s.api.SyncDevices
		}
		p, err := s.readPage(ctx, step, fetchPage, cursor, backoff)
		if err != nil {
			return err
		}
		summary.Pages++
		devices, next, until, more := p.Snapshot()
		if tx.Apply(ctx, devices, until) != nil {
			return ErrUnavailable
		}
		summary.DevicesSeen += len(devices)
		// The final sync cursor may be unchanged for an empty incremental response;
		// repeated cursors are forbidden only when a continuation is required.
		if !more {
			if tx.Commit(ctx, Cursor{next, s.now().UTC()}) != nil {
				return ErrUnavailable
			}
			summary.ReadbackRowsWritten = tx.ReadbackRows()
			return nil
		}
		if seen[next] {
			return ErrPageBound
		}
		seen[next] = true
		cursor = next
	}
	return ErrPageBound
}

// The retry budget is shared across the run, not renewed for every page or
// cursor reset. Normal continuations do not wait. A retry uses the same cursor.
type pageBackoff struct {
	remaining int
	next      time.Duration
	maximum   time.Duration
}

func (b *pageBackoff) delay(ctx context.Context, err error) (time.Duration, bool) {
	var provider *ade.ADEError
	if b.remaining == 0 || !errors.As(err, &provider) || !provider.Retryable() {
		return 0, false
	}
	delay := max(b.next, provider.RetryAfter())
	if delay > b.maximum {
		return 0, false // Do not retry earlier than the provider requested.
	}
	if jitter := min(b.next, b.maximum-delay); jitter > 0 {
		delay += time.Duration(rand.Int64N(int64(jitter))) // #nosec G404 -- retry jitter, not a security value.
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
		return 0, false
	}
	b.remaining--
	b.next += min(b.next, b.maximum-b.next)
	return delay, true
}

func (s *Service) readPage(ctx context.Context, step obs.Step, fetch func(context.Context, string) (ade.DevicePage, error), cursor string, backoff *pageBackoff) (ade.DevicePage, error) {
	for {
		pageCtx, end := obs.StartStep(ctx, obs.SurfaceADE, step)
		page, err := fetch(pageCtx, cursor)
		if err != nil {
			ade.RecordFailure(pageCtx, err)
		}
		end()
		delay, retry := backoff.delay(ctx, err)
		if !retry {
			return page, err
		}
		if s.wait(ctx, delay) != nil {
			return ade.DevicePage{}, err
		}
	}
}

func (s *Service) Define(ctx context.Context, target Target, p ade.ProfileDefinition) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	frozen := s.origin + "/mdm/v1/ade/enroll"
	if p.URL != "" && p.URL != frozen {
		return "", ErrInvalid
	}
	if p.ConfigurationWebURL != "" && p.ConfigurationWebURL != s.origin+"/mdm/v1/ade/auth" {
		return "", ErrInvalid
	}
	p.URL = frozen
	if err := ValidateDefinition(target, p); err != nil {
		return "", err
	}
	id, err := s.api.DefineProfile(ctx, p)
	if err != nil {
		return "", err
	}
	// Observation-only stores may keep the older projection contract. Only a
	// store that explicitly records Define provenance can qualify the bridge.
	var saveErr error
	if defined, ok := s.store.(interface {
		PutDefinedProfile(context.Context, Binding, string, Target, ade.ProfileDefinition) error
	}); ok {
		saveErr = defined.PutDefinedProfile(ctx, s.binding, id, target, p)
	} else {
		saveErr = s.store.PutProfile(ctx, s.binding, id, target, p)
	}
	if saveErr != nil {
		return "", ErrUnavailable
	}
	return id, nil
}
func (s *Service) Fetch(ctx context.Context, target Target, id string) (ade.ProfileDefinition, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if !ascii(id, 255) {
		return ade.ProfileDefinition{}, ErrInvalid
	}
	p, err := s.api.FetchProfile(ctx, id)
	if err != nil {
		return ade.ProfileDefinition{}, err
	}
	if (p.ConfigurationWebURL != "" && p.ConfigurationWebURL != s.origin+"/mdm/v1/ade/auth") || p.URL != s.origin+"/mdm/v1/ade/enroll" || !profileValid(target, p) {
		return ade.ProfileDefinition{}, ErrInvalid
	}
	if s.store.PutProfile(ctx, s.binding, id, target, p) != nil {
		return ade.ProfileDefinition{}, ErrUnavailable
	}
	return p, nil
}
func (s *Service) Assign(ctx context.Context, id string, serials []string) (ade.AssignmentResponse, error) {
	return s.assign(ctx, id, serials, nil)
}

func (s *Service) assign(ctx context.Context, id string, serials []string, defaultChangeID *uuid.UUID) (ade.AssignmentResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if !ascii(id, 255) || len(serials) == 0 || len(serials) > 1000 {
		return ade.AssignmentResponse{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, serial := range serials {
		if !ascii(serial, 127) || seen[serial] {
			return ade.AssignmentResponse{}, ErrInvalid
		}
		seen[serial] = true
	}
	if defaultChangeID == nil {
		if err := s.store.CheckAssignment(ctx, s.binding, id, serials); err != nil {
			if errors.Is(err, ErrInvalid) {
				return ade.AssignmentResponse{}, ErrInvalid
			}
			return ade.AssignmentResponse{}, ErrUnavailable
		}
	}
	// Sync/profile observation stores remain usable, but assignment is an
	// external effect: an implementation without durable intents must fail
	// before any provider request, not silently fall back to observation writes.
	intents, ok := s.store.(assignmentIntentStore)
	if !ok {
		return ade.AssignmentResponse{}, ErrUnavailable
	}
	register := intents.registerAssignment
	if defaultChangeID != nil {
		defaults, ok := s.store.(interface {
			registerAssignmentIntent(context.Context, Binding, string, []string, int, *uuid.UUID) (assignmentIntent, error)
		})
		if !ok {
			return ade.AssignmentResponse{}, ErrUnavailable
		}
		register = func(ctx context.Context, b Binding, profile string, serials []string, attempt int) (assignmentIntent, error) {
			return defaults.registerAssignmentIntent(ctx, b, profile, serials, attempt, defaultChangeID)
		}
	}
	out := ade.AssignmentResponse{ProfileUUID: id, Devices: map[string]string{}}
	pending := append([]string(nil), serials...)
	for attempt := 1; attempt <= maxAssignAttempts; attempt++ {
		intent, err := register(ctx, s.binding, id, pending, attempt)
		if err != nil {
			return ade.AssignmentResponse{}, err
		}
		if len(intent.serials) == 0 {
			return out, nil
		}
		result, err := s.api.AssignProfile(ctx, id, intent.serials)
		if err != nil {
			return ade.AssignmentResponse{}, err
		}
		if intents.completeAssignment(ctx, intent, result) != nil {
			return ade.AssignmentResponse{}, ErrUnavailable
		}
		for serial, state := range result.Devices {
			out.Devices[serial] = state
		}
		out.RetryAfterSeconds = result.RetryAfterSeconds
		pending = nil
		for serial, state := range result.Devices {
			if state == "THROTTLED" {
				pending = append(pending, serial)
			}
		}
		sort.Strings(pending)
		if len(pending) == 0 || attempt == maxAssignAttempts {
			return out, nil
		}
		delay := time.Second * time.Duration(1<<uint(attempt-1))
		// Never shorten the provider's minimum. A minimum outside the retry horizon
		// leaves THROTTLED persisted for the operator rather than sleeping unboundedly.
		if result.RetryAfterSeconds != nil {
			if *result.RetryAfterSeconds > int64(maxRetryDelay/time.Second) {
				return out, nil
			}
			minimum := time.Duration(*result.RetryAfterSeconds) * time.Second
			if minimum > delay {
				delay = minimum
			}
		}
		if s.wait(ctx, delay) != nil {
			return ade.AssignmentResponse{}, &ade.ADEError{Operation: "assign-profile", Code: "cancelled"}
		}
	}
	return out, nil
}

// These closed lists retain BrewMDM's selection of Setup Assistant panes and
// follow other/skipkeys.yaml at Apple's 27.3 release (4247d808) for changes.
// Version checks below enforce selected floors.
var sharedSkip = strings.Fields("Appearance AppleID AppStore Biometric Diagnostics EnableLockdownMode Intelligence LiquidGlass Location Passcode Payment Privacy Restore ScreenTime Siri SoftwareUpdate TermsOfAddress TOS UpdateCompleted Welcome")
var macSkip = strings.Fields("Accessibility FileVault iCloudDiagnostics iCloudStorage Keyboard TapToSetup")
var iosSkip = strings.Fields("AccessibilityAppearance ActionButton Android CameraButton DeviceFeaturesTour DeviceToDeviceMigration iMessageAndFaceTime Keyboard MessagingActivationUsingPhoneNumber Multitasking RestoreCompleted Safety SafetyAndHandling SIMSetup SpokenLanguage WatchMigration")

// AllowsWebSignIn checks the target and Setup Assistant choices for web sign-in
// independently of the service-owned URL.
func (t Target) AllowsWebSignIn(p ade.ProfileDefinition) bool {
	if !p.IsMandatory || (p.AutoAdvanceSetup != nil && *p.AutoAdvanceSetup) {
		return false
	}
	switch t.Platform {
	case "macos":
		return t.Major > 10 || t.Major == 10 && t.Minor >= 15
	case "ios", "ipados":
		return t.Major >= 13
	default:
		return false
	}
}

// ValidateDefinition checks the native ADE authoring rules without performing
// any provider call or store operation. The caller supplies any local URLs.
func ValidateDefinition(target Target, profile ade.ProfileDefinition) error {
	if !profileValid(target, profile) || profile.AutoAdvanceSetup != nil && *profile.AutoAdvanceSetup && (!profile.IsSupervised || profile.Language == nil || profile.Region == nil) {
		return ErrInvalid
	}
	if !profile.IsMDMRemovable && !profile.IsSupervised {
		return ErrNonRemovableUnsupervised
	}
	return nil
}

func profileValid(t Target, p ade.ProfileDefinition) bool {
	if p.ConfigurationWebURL != "" && !t.AllowsWebSignIn(p) {
		return false
	}
	if (t.Platform != "macos" && t.Platform != "ios" && t.Platform != "ipados") || t.Major < 1 || t.Major > 27 || t.Minor < 0 || t.Minor > 99 || !ascii(p.ProfileName, 125) || len(p.SkipSetupItems) > 64 || p.DoNotUseProfileFromBackup != nil || p.IsReturnToService != nil || p.IsMultiUser != nil {
		return false
	}
	if (p.AutoAdvanceSetup != nil || p.Language != nil || p.Region != nil) && (!t.OffersAutoAdvance() || !p.ValidSetupLocale()) {
		return false
	}
	for v, limit := range map[*string]int{p.Department: 125, p.SupportEmailAddress: 250, p.SupportPhoneNumber: 50} {
		if v != nil && !ascii(*v, limit) {
			return false
		}
	}
	allowed := map[string]bool{}
	for _, key := range sharedSkip {
		allowed[key] = true
	}
	extra := iosSkip
	if t.Platform == "macos" {
		extra = macSkip
	}
	for _, key := range extra {
		allowed[key] = true
	}
	seen := map[string]bool{}
	for _, key := range p.SkipSetupItems {
		if !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
		major, minor := 0, 0
		switch key {
		case "LiquidGlass", "DeviceFeaturesTour":
			major = 27
		case "Multitasking":
			major = 26
		case "SafetyAndHandling":
			major, minor = 18, 4
		case "Keyboard":
			if t.Platform == "macos" {
				major = 15
			}
		case "TapToSetup":
			major, minor = 15, 4
		case "SoftwareUpdate":
			if t.Platform == "macos" {
				major, minor = 15, 4
			}
		case "UpdateCompleted":
			if t.Platform == "macos" {
				major, minor = 26, 1
			}
		}
		if t.Major < major || (t.Major == major && t.Minor < minor) {
			return false
		}
	}
	return true
}
