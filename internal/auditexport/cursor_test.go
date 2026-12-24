package auditexport

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestWindowCursorBoundsAndFilterBinding(t *testing.T) {
	service := &Service{}
	// The longest RFC3339Nano encoding includes a nine-digit fraction and offset.
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("maximum-offset", 23*3600+59*60))
	boundary := windowBoundary{at, "ffffffff-ffff-4fff-bfff-ffffffffffff"}
	names := audit.KnownFoundationEventNames()
	category := strings.Repeat("a", 64)
	actor := "ffffffff-ffff-4fff-bfff-ffffffffffff"
	// A control byte expands from one to six JSON bytes; HTML escaping and
	// multibyte rune cases ensure the bound is not just the ordinary ASCII case.
	for _, search := range []string{strings.Repeat("\x00", 100), strings.Repeat("<", 100), strings.Repeat("\"", 100), strings.Repeat("é", 50)} {
		query := TimelineQuery{Category: category, ActorUserID: actor, Search: search, EventNames: names}
		if !query.Valid() {
			t.Fatal("worst-case filters should be admitted")
		}
		claims := windowClaims{Upper: boundary, Lower: boundary, Before: &boundary, FilterDigest: windowFilterDigest(query)}
		token := service.signWindow(claims)
		// Independent conservative budget: all three boundary fields and JSON framing,
		// fixed 64-character digest, top-level field names/punctuation, false boolean.
		const maximumPayload = 3*(35+36+17) + 64 + 100
		maximumToken := base64.RawURLEncoding.EncodedLen(maximumPayload) + 1 + base64.RawURLEncoding.EncodedLen(32)
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
		if err != nil || len(payload) > maximumPayload || len(token) > maximumToken || maximumToken >= 4096 {
			t.Fatalf("cursor size payload=%d token=%d bound=%d: %v", len(payload), len(token), maximumToken, err)
		}
		query.Cursor = token
		if !query.Valid() {
			t.Fatal("server-produced cursor rejected by Valid")
		}
		parsed, err := service.parseWindow(token, query)
		if err != nil || !parsed.Upper.At.Equal(at) || parsed.Before == nil {
			t.Fatalf("cursor parse: %+v, %v", parsed, err)
		}
		reversed := append([]string(nil), names...)
		for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
			reversed[i], reversed[j] = reversed[j], reversed[i]
		}
		if _, err := service.parseWindow(token, TimelineQuery{Category: category, ActorUserID: actor, Search: " " + search + " ", EventNames: reversed}); err != nil {
			t.Fatalf("equivalent canonical filters rejected: %v", err)
		}
		for _, changed := range []TimelineQuery{{Category: "b", ActorUserID: actor, Search: search, EventNames: names}, {Category: category, Search: search, EventNames: names}, {Category: category, ActorUserID: actor, Search: "changed", EventNames: names}, {Category: category, ActorUserID: actor, Search: search, EventNames: names[:1]}} {
			if _, err := service.parseWindow(token, changed); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("filter replay accepted: %+v, %v", changed, err)
			}
		}
		t.Logf("search bytes=%d: payload=%d token=%d maximum=%d", len(search), len(payload), len(token), maximumToken)
	}
	// Valid accepts arbitrary search bytes. JSON replacement of invalid UTF-8
	// must not let a cursor for one such search be replayed with another.
	invalidSearch := strings.Repeat("\xff", 100)
	otherInvalidSearch := strings.Repeat("\xfe", 100)
	if !(TimelineQuery{Search: invalidSearch}).Valid() {
		t.Fatal("100-byte search should be admitted")
	}
	invalidToken := service.signWindow(windowClaims{Upper: boundary, Lower: boundary, FilterDigest: windowFilterDigest(TimelineQuery{Search: invalidSearch})})
	if _, err := service.parseWindow(invalidToken, TimelineQuery{Search: invalidSearch}); err != nil {
		t.Fatalf("invalid UTF-8 search failed its own continuation: %v", err)
	}
	if _, err := service.parseWindow(invalidToken, TimelineQuery{Search: otherInvalidSearch}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("distinct invalid UTF-8 search replay accepted: %v", err)
	}
	// Old signed claims have no digest. Refuse them with the ordinary invalid-request
	// error rather than treating an omitted digest as an unrestricted filter set.
	raw, err := json.Marshal(map[string]any{"upper": boundary, "lower": boundary, "eventNames": names, "category": category, "actorId": actor, "search": ""})
	if err != nil {
		t.Fatal(err)
	}
	var legacy windowClaims
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := service.parseWindow(service.signWindow(legacy), TimelineQuery{Category: category, ActorUserID: actor, EventNames: names}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("legacy cursor: %v", err)
	}
}

// The closed audit vocabulary is its own bound on how many event names a filter
// or an export scope may carry: choosing every one of them is always admitted,
// and a name listed twice or an unknown name never is.
func TestEventNameSelectionIsBoundedByTheVocabulary(t *testing.T) {
	names := audit.KnownFoundationEventNames()
	if !validEventNames(names) || !(Scope{EventTypes: names}).valid() {
		t.Fatalf("selecting all %d event names was refused", len(names))
	}
	if validEventNames(append(append([]string{}, names...), names[0])) || (Scope{EventTypes: append(append([]string{}, names...), names[0])}).valid() {
		t.Fatal("more names than the vocabulary holds were admitted")
	}
	if validEventNames([]string{names[0], names[0]}) || validEventNames([]string{"not.an.event"}) {
		t.Fatal("a repeated or unknown name was admitted")
	}
}
