package adesync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

var fixtureNow = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type tokenSource struct{}

func (tokenSource) Load(_ context.Context, c ade.CredentialCoordinates) (*ade.ServerToken, error) {
	return ade.ParseServerToken([]byte(`{"consumer_key":"synthetic","consumer_secret":"synthetic-secret","access_token":"synthetic-access","access_secret":"synthetic-access-secret","access_token_expiry":"2031-01-01T00:00:00Z"}`), c, fixtureNow)
}
func wireClient(t *testing.T, f transport) *ade.Client {
	t.Helper()
	c, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM offline sync test", Now: func() time.Time { return fixtureNow }, Transport: transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "mdmenrollment.apple.com" || r.Header.Get("User-Agent") == "" || r.Header.Get("X-Server-Protocol-Version") != "10" {
			t.Fatal("incorrect actual request headers or host")
		}
		if r.URL.Path == "/session" {
			return reply(200, `{"auth_session_token":"SYNTHETIC-SESSION"}`), nil
		}
		return f(r)
	})}, tokenSource{})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.BindCredential(context.Background(), ade.CredentialCoordinates{Reference: "constructed-custody", Version: "constructed-v1"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.ClearCredential)
	return c
}
func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
func page(cursor string, more bool, records string) string {
	return `{"cursor":"` + cursor + `","fetched_until":"2030-01-01T00:00:00Z","more_to_follow":` + map[bool]string{true: "true", false: "false"}[more] + `,"devices":[` + records + `]}`
}

type memoryStore struct {
	cursor          Cursor
	records         []ade.Device
	profiles        map[string]ade.ProfileDefinition
	assignments     []map[string]string
	resets, commits int
	fail            bool
}
type memoryTx struct {
	store        *memoryStore
	records      []ade.Device
	reset        bool
	readbackRows int64
}

func (m *memoryStore) BeginSync(context.Context, Binding) (SyncTransaction, error) {
	return &memoryTx{store: m, records: append([]ade.Device(nil), m.records...)}, nil
}
func (m *memoryTx) Cursor() Cursor              { return m.store.cursor }
func (*memoryTx) LastFullSync() time.Time       { return time.Time{} }
func (m *memoryTx) ReadbackRows() int64         { return m.readbackRows }
func (m *memoryTx) Reset(context.Context) error { m.reset = true; m.records = nil; return nil }
func (m *memoryTx) Apply(_ context.Context, ds []ade.Device, _ time.Time) error {
	m.records = append(m.records, ds...)
	m.readbackRows += int64(len(ds))
	return nil
}
func (m *memoryTx) Commit(_ context.Context, c Cursor) error {
	if m.store.fail {
		return errors.New("raw SQL private cursor")
	}
	m.store.cursor = c
	m.store.records = m.records
	m.store.commits++
	if m.reset {
		m.store.resets++
	}
	return nil
}
func (m *memoryTx) Close(context.Context) {}
func (m *memoryStore) PutProfile(_ context.Context, _ Binding, id string, _ Target, p ade.ProfileDefinition) error {
	if m.profiles == nil {
		m.profiles = map[string]ade.ProfileDefinition{}
	}
	m.profiles[id] = p
	return nil
}
func (m *memoryStore) CheckAssignment(_ context.Context, _ Binding, id string, _ []string) error {
	if _, ok := m.profiles[id]; !ok {
		return ErrInvalid
	}
	return nil
}
func (m *memoryStore) SaveAssignment(_ context.Context, _ Binding, _ string, results map[string]string, _ int) error {
	detachedResults := map[string]string{}
	for k, v := range results {
		detachedResults[k] = v
	}
	m.assignments = append(m.assignments, detachedResults)
	return nil
}
func service(t *testing.T, m *memoryStore, f transport) *Service {
	t.Helper()
	s, e := New(wireClient(t, f), m, Binding{"synthetic-server", "v1"}, "https://control.example.invalid")
	if e != nil {
		t.Fatal(e)
	}
	s.now = func() time.Time { return fixtureNow }
	return s
}

func TestSyncPersistsContinuationAndRecoversCursor(t *testing.T) {
	for _, code := range []string{"EXPIRED_CURSOR", "INVALID_CURSOR", "CURSOR_REQUIRED"} {
		t.Run(code, func(t *testing.T) {
			m := &memoryStore{cursor: Cursor{"OLD-PRIVATE", fixtureNow.Add(-time.Hour)}}
			calls := []string{}
			s := service(t, m, func(r *http.Request) (*http.Response, error) {
				raw, _ := io.ReadAll(r.Body)
				var input struct {
					Cursor string `json:"cursor"`
				}
				_ = json.Unmarshal(raw, &input)
				calls = append(calls, r.URL.Path+":"+input.Cursor)
				switch len(calls) {
				case 1:
					return reply(400, `{"error":"`+code+`"}`), nil
				case 2:
					return reply(200, page("FULL-NEXT", true, `{"serial_number":"A","model":"first"}`)), nil
				case 3:
					return reply(200, page("SAVED", false, `{"serial_number":"B"}`)), nil
				case 4:
					return reply(200, page("NEW-SAVED", false, `{"serial_number":"A","op_type":"modified","op_date":"2030-01-01T00:00:01.123456789Z"}`)), nil
				default:
					t.Fatal("unbounded unexpected request")
					return nil, nil
				}
			})
			if err := s.Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
			if m.cursor.Value != "SAVED" || m.commits != 1 || m.resets != 1 || len(m.records) != 2 {
				t.Fatal("full refetch did not atomically persist observations and cursor")
			}
			if err := s.Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
			want := []string{"/devices/sync:OLD-PRIVATE", "/server/devices:", "/server/devices:FULL-NEXT", "/devices/sync:SAVED"}
			if !reflect.DeepEqual(calls, want) || m.cursor.Value != "NEW-SAVED" {
				t.Fatal("restart did not read persisted incremental cursor")
			}
		})
	}
}
func TestSyncSevenDayExpiryAndFailureAtomicity(t *testing.T) {
	t.Run("seven-day", func(t *testing.T) {
		m := &memoryStore{cursor: Cursor{"OLD", fixtureNow.Add(-7 * 24 * time.Hour)}}
		s := service(t, m, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/server/devices" {
				t.Fatal("expired cursor sent to incremental endpoint")
			}
			return reply(200, page("FRESH", false, `{"serial_number":"A"}`)), nil
		})
		if err := s.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		if m.cursor.Value != "FRESH" || m.resets != 1 {
			t.Fatal("expired cursor not replaced")
		}
	})
	t.Run("rollback", func(t *testing.T) {
		m := &memoryStore{cursor: Cursor{"KEEP", fixtureNow.Add(-time.Hour)}, fail: true}
		s := service(t, m, func(*http.Request) (*http.Response, error) {
			return reply(200, page("UNCOMMITTED", false, `{"serial_number":"A","op_type":"added","op_date":"2030-01-01T00:00:00Z"}`)), nil
		})
		err := s.Sync(context.Background())
		if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "private") || m.cursor.Value != "KEEP" || len(m.records) != 0 {
			t.Fatal("failed persistence leaked cause or advanced checkpoint")
		}
	})
	t.Run("stalled", func(t *testing.T) {
		m := &memoryStore{}
		calls := 0
		s := service(t, m, func(*http.Request) (*http.Response, error) {
			calls++
			return reply(200, page("SAME", true, `{"serial_number":"A"}`)), nil
		})
		if err := s.Sync(context.Background()); !errors.Is(err, ErrPageBound) || calls != 2 || m.commits != 0 {
			t.Fatal("stalled pagination not refused atomically")
		}
	})
}
func TestAssignmentRetriesOnlyThrottledAndPersistsEveryResult(t *testing.T) {
	t.Parallel()
	calls := 0
	waits := []time.Duration{}
	s, history := assignmentService(t, func(r *http.Request) (*http.Response, error) {
		calls++
		var input struct {
			Devices []string `json:"devices"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		if calls == 1 {
			if len(input.Devices) != 4 {
				t.Fatal("initial serial set lost")
			}
			return reply(200, `{"profile_uuid":"profile","devices":{"A":"THROTTLED","B":"NOT_ACCESSIBLE","C":"FAILED","D":"SUCCESS"},"retry_after_seconds":4}`), nil
		}
		if !reflect.DeepEqual(input.Devices, []string{"A"}) {
			t.Fatal("retried terminal or successful device")
		}
		return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
	})
	s.wait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	out, err := s.Assign(context.Background(), "profile", []string{"A", "B", "C", "D"})
	if err != nil {
		t.Fatal(err)
	}
	assignments := history()
	if calls != 2 || !reflect.DeepEqual(waits, []time.Duration{4 * time.Second}) || len(assignments) != 2 || assignments[0]["B"] != "NOT_ACCESSIBLE" || assignments[0]["C"] != "FAILED" || out.Devices["A"] != "SUCCESS" {
		t.Fatal("retry selection, minimum delay or persisted terminal results incorrect")
	}
}
func TestAssignmentBoundedBackoff(t *testing.T) {
	t.Parallel()
	for _, minimum := range []int{0, 600} {
		t.Run(time.Duration(minimum).String(), func(t *testing.T) {
			calls := 0
			waits := []time.Duration{}
			s, history := assignmentService(t, func(*http.Request) (*http.Response, error) {
				calls++
				raw, _ := json.Marshal(map[string]any{"profile_uuid": "profile", "devices": map[string]string{"A": "THROTTLED"}, "retry_after_seconds": minimum})
				return reply(200, string(raw)), nil
			})
			s.wait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
			out, err := s.Assign(context.Background(), "profile", []string{"A"})
			if err != nil {
				t.Fatal(err)
			}
			if out.Devices["A"] != "THROTTLED" || len(history()) != calls {
				t.Fatal("final throttle state not persisted")
			}
			if minimum == 600 {
				if calls != 1 || len(waits) != 0 {
					t.Fatal("server minimum exceeded bounded retry horizon")
				}
			} else if calls != 3 || !reflect.DeepEqual(waits, []time.Duration{time.Second, 2 * time.Second}) {
				t.Fatal("throttling backoff not bounded exponentially")
			}
		})
	}
}
func TestProfileFrozenURLAndSkipKeys(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		target    Target
		valid     bool
	}{
		{"mac-liquidglass", "LiquidGlass", Target{"macos", 27, 0}, true}, {"mac-floor", "LiquidGlass", Target{"macos", 26, 0}, false},
		{"ios-tour", "DeviceFeaturesTour", Target{"ios", 27, 0}, true}, {"mac-ios-key", "DeviceFeaturesTour", Target{"macos", 27, 0}, false},
		{"ios-multitasking-floor", "Multitasking", Target{"ios", 25, 0}, false}, {"removed", "OSShowcase", Target{"macos", 27, 0}, false},
		{"unknown", "Unknown", Target{"ios", 27, 0}, false}, {"mac-software-floor", "SoftwareUpdate", Target{"macos", 15, 3}, false},
		{"mac-update-floor", "UpdateCompleted", Target{"macos", 26, 0}, false}, {"ios-safety-floor", "SafetyAndHandling", Target{"ios", 18, 3}, false},
		{"mac-tap-to-setup-below-floor", "TapToSetup", Target{"macos", 15, 3}, false},
		{"mac-tap-to-setup-at-floor", "TapToSetup", Target{"macos", 15, 4}, true},
		{"mac-tap-to-setup-later-major", "TapToSetup", Target{"macos", 26, 0}, true},
		{"mac-keyboard-below-floor", "Keyboard", Target{"macos", 14, 9}, false},
		{"mac-keyboard-at-floor", "Keyboard", Target{"macos", 15, 0}, true},
		{"mac-keyboard-later-major", "Keyboard", Target{"macos", 26, 0}, true},
		{"ios-keyboard-unchanged", "Keyboard", Target{"ios", 13, 0}, true},
		{"ipados-keyboard-unchanged", "Keyboard", Target{"ipados", 13, 0}, true},
		{"ios-tap-to-setup-refused", "TapToSetup", Target{"ios", 27, 0}, false},
		{"ipados-tap-to-setup-refused", "TapToSetup", Target{"ipados", 27, 0}, false},
		{"mac-keyboard-in-release", "Keyboard", Target{"macos", 27, 3}, true},
		{"mac-tap-to-setup-in-release", "TapToSetup", Target{"macos", 27, 3}, true},
		{"mac-unlock-with-watch-never-shipped", "UnlockWithWatch", Target{"macos", 15, 0}, false},
		{"mac-unlock-with-watch-removed", "UnlockWithWatch", Target{"macos", 27, 3}, false},
		{"mac-tv-remote-tutorial-refused", "RemoteTutorial", Target{"macos", 27, 3}, false},
		{"ios-tv-siri-mic-refused", "SiriMic", Target{"ios", 27, 3}, false},
		{"ios-zoom-removed", "Zoom", Target{"ios", 27, 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &memoryStore{}
			calls := 0
			s := service(t, m, func(r *http.Request) (*http.Response, error) {
				calls++
				var p ade.ProfileDefinition
				if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
					t.Fatal(err)
				}
				if p.URL != "https://control.example.invalid/mdm/v1/ade/enroll" {
					t.Fatal("profile enrollment URL drifted")
				}
				if !reflect.DeepEqual(p.SkipSetupItems, []string{tc.key}) {
					t.Fatalf("provider got skip keys %v, want [%s]", p.SkipSetupItems, tc.key)
				}
				return reply(200, `{"profile_uuid":"profile"}`), nil
			})
			id, err := s.Define(context.Background(), tc.target, ade.ProfileDefinition{ProfileName: "Synthetic profile", IsMandatory: true, IsSupervised: true, AwaitDeviceConfigured: true, SkipSetupItems: []string{tc.key}})
			if tc.valid {
				if err != nil || id != "profile" || m.profiles[id].URL == "" || calls != 1 || !reflect.DeepEqual(m.profiles[id].SkipSetupItems, []string{tc.key}) {
					t.Fatalf("valid skip key %s not defined and persisted: err=%v, provider calls=%d", tc.key, err, calls)
				}
			} else if !errors.Is(err, ErrInvalid) || calls != 0 || len(m.profiles) != 0 {
				t.Fatalf("invalid skip key %s was not refused before provider and store: err=%v, provider calls=%d", tc.key, err, calls)
			}
		})
	}
	t.Run("foreign-url", func(t *testing.T) {
		s := service(t, &memoryStore{}, func(*http.Request) (*http.Response, error) { t.Fatal("foreign URL reached provider"); return nil, nil })
		_, err := s.Define(context.Background(), Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "P", URL: "https://other.invalid/enroll", SkipSetupItems: []string{}})
		if !errors.Is(err, ErrInvalid) {
			t.Fatal("foreign profile URL accepted")
		}
	})
	t.Run("fetch", func(t *testing.T) {
		m := &memoryStore{}
		s := service(t, m, func(*http.Request) (*http.Response, error) {
			return reply(200, `{"profile_name":"P","url":"https://control.example.invalid/mdm/v1/ade/enroll","skip_setup_items":["LiquidGlass"]}`), nil
		})
		p, err := s.Fetch(context.Background(), Target{"macos", 27, 0}, "profile")
		if err != nil || p.ProfileName != "P" || m.profiles["profile"].URL == "" {
			t.Fatal("fetch did not validate and persist profile")
		}
	})
	t.Run("fetch-refuses-unlock-with-watch", func(t *testing.T) {
		m := &memoryStore{}
		s := service(t, m, func(*http.Request) (*http.Response, error) {
			return reply(200, `{"profile_name":"P","url":"https://control.example.invalid/mdm/v1/ade/enroll","skip_setup_items":["UnlockWithWatch"]}`), nil
		})
		_, err := s.Fetch(context.Background(), Target{"macos", 27, 3}, "profile")
		if !errors.Is(err, ErrInvalid) || len(m.profiles) != 0 {
			t.Fatalf("fetch accepted or stored a profile with UnlockWithWatch: err=%v, stored=%d", err, len(m.profiles))
		}
	})
}

// Apple accepts is_mdm_removable false only with is_supervised true. The
// refusal precedes the provider call and the store write.
func TestDefineRefusesUnsupervisedNonRemovableProfileBeforeProvider(t *testing.T) {
	define := func(t *testing.T, removable, supervised bool) (int, *memoryStore, error) {
		t.Helper()
		m := &memoryStore{}
		calls := 0
		s := service(t, m, func(r *http.Request) (*http.Response, error) {
			calls++
			var wire map[string]any
			if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
				t.Fatal(err)
			}
			if wire["is_mdm_removable"] != removable || wire["is_supervised"] != supervised {
				t.Fatal("explicit booleans did not reach the wire unchanged")
			}
			return reply(200, `{"profile_uuid":"profile"}`), nil
		})
		_, err := s.Define(context.Background(), Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "P", IsMDMRemovable: removable, IsSupervised: supervised, SkipSetupItems: []string{}})
		return calls, m, err
	}
	calls, m, err := define(t, false, false)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "is_mdm_removable") || !strings.Contains(err.Error(), "is_supervised") {
		t.Fatalf("unsupervised non-removable profile not refused by key: %v", err)
	}
	if calls != 0 || len(m.profiles) != 0 {
		t.Fatal("refused profile reached the provider or the store")
	}
	for _, accepted := range []struct{ removable, supervised bool }{{true, false}, {true, true}, {false, true}} {
		if calls, m, err = define(t, accepted.removable, accepted.supervised); err != nil || calls != 1 || m.profiles["profile"].URL == "" {
			t.Fatalf("removable=%v supervised=%v refused: %v", accepted.removable, accepted.supervised, err)
		}
	}
}

// DefaultContact fills only an empty field it is asked to fill, and only from a
// value that is set.
func TestDefaultContactNeverReplacesAStatedField(t *testing.T) {
	own := "own@example.test"
	s := &Service{}
	if filled, err := s.DefaultContact(t.Context(), &ade.ProfileDefinition{}, ContactFields[:]); err != nil || filled != nil {
		t.Fatalf("no source: %v, %v", filled, err)
	}
	s.WithContactDefaults(func(context.Context) (ContactDefaults, error) {
		return ContactDefaults{SupportEmailAddress: "help@example.test"}, nil
	})
	stated := ade.ProfileDefinition{SupportEmailAddress: &own}
	if filled, err := s.DefaultContact(t.Context(), &stated, ContactFields[:]); err != nil || filled != nil || *stated.SupportEmailAddress != own || stated.SupportPhoneNumber != nil {
		t.Fatalf("stated: %v, %v, %+v", filled, err, stated)
	}
	if _, err := s.DefaultContact(t.Context(), &stated, []string{"department"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a field with no default = %v, want ErrInvalid", err)
	}
}
