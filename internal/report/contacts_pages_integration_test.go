package report

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// pageContactOpener opens every contact but the unreadable ones.
type pageContactOpener struct{ unreadable map[string]bool }

func (opener pageContactOpener) OpenEmailIdentity(_ context.Context, id string, _ brewcrypto.SealedEmailIdentity) ([]byte, error) {
	if opener.unreadable[id] {
		return nil, errors.New("unreadable")
	}
	return []byte("contact@" + id + ".example.test"), nil
}

type refusingContactSessions struct{}

func (refusingContactSessions) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return auth.Session{}, auth.ErrSessionUnavailable
}

type recipientPage struct {
	Items      []SelectableRecipient `json:"items"`
	NextCursor *string               `json:"nextCursor"`
}

func (page recipientPage) ids() []string {
	ids := make([]string, 0, len(page.Items))
	for _, item := range page.Items {
		ids = append(ids, item.EmailIdentityID)
	}
	return ids
}

// recipientPages reads the picker's route, pageItems contacts at a time.
func recipientPages(ctx context.Context, t *testing.T, harness *testdb.Harness, sessions HTTPSessions, opener ContactOpener, pageItems int) func(query string) (int, recipientPage) {
	t.Helper()
	directory, err := NewRecipientDirectory(harness.ApplicationPool(), opener, pageItems)
	if err != nil {
		t.Fatal(err)
	}
	schedules, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPConfig{
		Sessions: sessions, Generator: contactTestGenerator{}, Limits: scheduleTestLimits(),
		GeneratedAt: func(*http.Request) (time.Time, error) { return time.Now().UTC(), nil },
		Schedules:   schedules, Recipients: directory, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	return func(query string) (int, recipientPage) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/report-recipients"+query, nil).WithContext(ctx)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		var page recipientPage
		if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
			t.Fatalf("picker%s = %d %q: %v", query, recorder.Code, recorder.Body.String(), err)
		}
		return recorder.Code, page
	}
}

func recipientPageAt(t *testing.T, read func(string) (int, recipientPage), cursor *string) recipientPage {
	t.Helper()
	query := ""
	if cursor != nil {
		query = "?cursor=" + url.QueryEscape(*cursor)
	}
	code, page := read(query)
	if code != http.StatusOK {
		t.Fatalf("page at %q = %d", query, code)
	}
	return page
}

// seedSelectableContacts persists n verified contacts, three to a microsecond
// so that pages end among equal times, and returns them in (time, ID) order.
func seedSelectableContacts(ctx context.Context, t *testing.T, harness *testdb.Harness, n int) []string {
	t.Helper()
	at := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	ids := make([]string, 0, n)
	for start := 0; start < n; start += 3 {
		group := []string{}
		for index := start; index < min(start+3, n); index++ {
			user, contact := uuid.New(), uuid.New()
			if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
				INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user); err != nil {
				t.Fatal(err)
			}
			seedOIDCContact(ctx, t, harness, user, contact, "verified", make([]byte, 12), []byte("x"), make([]byte, 16))
			if _, err := harness.AdminPool().Exec(ctx, `UPDATE user_email_identities SET created_at=$2 WHERE id=$1`, contact, at.Add(time.Duration(start)*time.Microsecond)); err != nil {
				t.Fatal(err)
			}
			group = append(group, contact.String())
		}
		slices.Sort(group)
		ids = append(ids, group...)
	}
	return ids
}

// Every eligible contact is on some page, past the page bound and past one that
// cannot be read. A contact retired between pages, the one a cursor names
// included, moves no other contact, and one verified later comes at the end.
func TestRecipientDirectoryPagesReachEveryContactInAStableOrder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	_, _, first := seedScheduleAuthority(ctx, t, harness) // created before the rest
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pageItems := int(limits.PageItems) // #nosec G115 -- a small published bound.
	contacts := append([]string{first.String()}, seedSelectableContacts(ctx, t, harness, 2*pageItems+5)...)
	unreadable := contacts[pageItems-1] // ends the first page, so its cursor names it
	later := contacts[pageItems+7]
	read := recipientPages(ctx, t, harness, contactTestSessions{user: uuid.NewString()}, pageContactOpener{unreadable: map[string]bool{unreadable: true}}, pageItems)

	page := recipientPageAt(t, read, nil)
	if !slices.Equal(page.ids(), contacts[:pageItems-1]) || page.NextCursor == nil {
		t.Fatalf("first page = %d contacts, next %v; want the first %d in order and a cursor", len(page.Items), page.NextCursor, pageItems-1)
	}
	for _, id := range []string{page.Items[0].EmailIdentityID, unreadable, later} {
		retireContact(ctx, t, harness, uuid.MustParse(id))
	}
	user, added := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	seedOIDCContact(ctx, t, harness, user, added, "verified", make([]byte, 12), []byte("x"), make([]byte, 16))
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE user_email_identities SET created_at=$2 WHERE id=$1`, added, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	walked := page.ids()
	for pages := 1; page.NextCursor != nil; pages++ {
		if pages > 5 {
			t.Fatal("the directory does not end")
		}
		cursor := page.NextCursor
		page = recipientPageAt(t, read, cursor)
		if again := recipientPageAt(t, read, cursor); !slices.Equal(again.ids(), page.ids()) {
			t.Fatalf("page %d is not stable", pages)
		}
		if len(page.Items) > pageItems {
			t.Fatalf("page %d holds %d contacts", pages, len(page.Items))
		}
		walked = append(walked, page.ids()...)
	}
	want := slices.DeleteFunc(append(slices.Clone(contacts), added.String()), func(id string) bool { return id == unreadable || id == later })
	if !slices.Equal(walked, want) {
		t.Fatalf("walked %d contacts, want %d: %v, want %v", len(walked), len(want), walked, want)
	}
}

// A cursor only continues the list it came from, and it carries no authority.
func TestRecipientDirectoryCursorIsRefusedUnlessTheListGaveIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	contacts := seedSelectableContacts(ctx, t, harness, 5)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	read := recipientPages(ctx, t, harness, contactTestSessions{user: uuid.NewString()}, pageContactOpener{}, 2)
	next := recipientPageAt(t, read, nil).NextCursor
	if next == nil {
		t.Fatal("no cursor past the first page")
	}
	raw, err := base64.RawURLEncoding.DecodeString(*next)
	if err != nil {
		t.Fatal(err)
	}
	type place struct {
		CreatedAt string `json:"createdAt"`
		ID        string `json:"id"`
	}
	var last place
	if err := json.Unmarshal(raw, &last); err != nil {
		t.Fatal(err)
	}
	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	if encode(last) != *next || last.ID != contacts[1] {
		t.Fatalf("cursor = %s, want the last contact of the page in its one form", raw)
	}
	changed := func(change func(*place)) string {
		from := last
		change(&from)
		return encode(from)
	}
	for name, cursor := range map[string]string{
		"empty":                 "",
		"not a cursor":          "next",
		"an id":                 last.ID,
		"padded":                *next + "=",
		"trailing bytes":        base64.RawURLEncoding.EncodeToString(append(slices.Clone(raw), ' ')),
		"an unknown field":      encode(map[string]any{"createdAt": last.CreatedAt, "id": last.ID, "limit": 1}),
		"a missing field":       encode(map[string]any{"id": last.ID}),
		"null":                  base64.RawURLEncoding.EncodeToString([]byte("null")),
		"another contact":       changed(func(p *place) { p.ID = contacts[4] }),
		"no contact":            changed(func(p *place) { p.ID = uuid.NewString() }),
		"an upper case id":      changed(func(p *place) { p.ID = strings.ToUpper(p.ID) }),
		"another time":          changed(func(p *place) { p.CreatedAt = "2020-01-01T00:00:00Z" }),
		"another zone":          changed(func(p *place) { p.CreatedAt = strings.Replace(p.CreatedAt, "Z", "+00:00", 1) }),
		"a finer time":          changed(func(p *place) { p.CreatedAt = strings.Replace(p.CreatedAt, "Z", ".000000001Z", 1) }),
		"longer than published": strings.Repeat("A", int(limits.CursorUTF8Bytes)+1), // #nosec G115 -- a small published bound.
	} {
		if code, page := read("?cursor=" + url.QueryEscape(cursor)); code != http.StatusBadRequest || len(page.Items) != 0 {
			t.Errorf("%s = %d with %d contacts, want 400", name, code, len(page.Items))
		}
	}
	exact := "cursor=" + url.QueryEscape(*next)
	for _, query := range []string{"?" + exact + "&" + exact, "?" + exact + "&search=x", "?search=x", "?" + exact + "&%zz", "?cursor"} {
		if code, _ := read(query); code != http.StatusBadRequest {
			t.Errorf("query %q = %d, want 400", query, code)
		}
	}
	refused := recipientPages(ctx, t, harness, refusingContactSessions{}, pageContactOpener{}, 2)
	if code, page := refused("?" + exact); code != http.StatusUnauthorized || len(page.Items) != 0 {
		t.Errorf("a cursor without a session = %d with %d contacts, want 401", code, len(page.Items))
	}
	if page := recipientPageAt(t, read, next); !slices.Equal(page.ids(), contacts[2:4]) {
		t.Fatalf("the second page = %v, want %v", page.ids(), contacts[2:4])
	}
}

// A saved recipient past the first page keeps its eligibility in the schedule's
// read model, which decides the console's notice, and survives an edit. Once it
// is retired the read model says so wherever it would be listed, and an edit
// that still names it is refused whole.
func TestSavedRecipientOnALaterPageIsResolvedByEligibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	user, session, first := seedScheduleAuthority(ctx, t, harness)
	contacts := seedSelectableContacts(ctx, t, harness, 5)
	last := uuid.MustParse(contacts[4])
	read := recipientPages(ctx, t, harness, contactTestSessions{user: user.String()}, pageContactOpener{}, 2)
	listed := recipientPageAt(t, read, nil)
	if slices.Contains(listed.ids(), last.String()) {
		t.Fatal("the saved recipient is on the first page")
	}
	limits := scheduleTestLimits()
	service, err := NewScheduleService(harness.ApplicationPool(), limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	saved, err := service.Create(ctx, user.String(), session.String(), "create-key", scheduleInputFor(limits, first, last))
	if err != nil {
		t.Fatal(err)
	}
	delivery := func() map[string]string {
		t.Helper()
		list, err := service.List(ctx, user.String(), session.String(), ScheduleListInput{})
		if err != nil || len(list.Items) != 1 {
			t.Fatalf("List = %#v: %v", list, err)
		}
		out := map[string]string{}
		for _, recipient := range list.Items[0].Recipients {
			out[recipient.EmailIdentityID] = recipient.Delivery
		}
		return out
	}
	edit := func(key string) error {
		input := scheduleInputFor(limits, first, last)
		input.CadenceSeconds++
		input.ExpectedUpdatedAt = saved.UpdatedAt.UTC().Format(time.RFC3339Nano)
		updated, err := service.Update(ctx, user.String(), session.String(), key, saved.ID, input)
		if err == nil {
			saved = updated
		}
		return err
	}
	if err := edit("edit-key"); err != nil {
		t.Fatalf("an edit that keeps the saved recipients: %v", err)
	}
	if got := delivery(); len(got) != 2 || got[first.String()] != DeliveryAvailable || got[last.String()] != DeliveryAvailable {
		t.Fatalf("saved recipients after an edit = %v, want both available", got)
	}
	retireContact(ctx, t, harness, last)
	if got := delivery(); len(got) != 2 || got[first.String()] != DeliveryAvailable || got[last.String()] != DeliveryUnavailable {
		t.Fatalf("saved recipients after one was retired = %v, want it unavailable", got)
	}
	if err := edit("stale-key"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an edit naming a retired recipient = %v, want it refused", err)
	}
	if got := delivery(); len(got) != 2 {
		t.Fatalf("a refused edit changed the saved recipients to %v", got)
	}
}
