package httpapi

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// A closed query admits each single key once and a list key any number of
// times; an empty, undecodable, non-UTF-8 or NUL value, an unknown key and a
// bare question mark are refused as a group.
func TestClosedQueryRefusesAnythingOutsideItsShape(t *testing.T) {
	t.Parallel()
	parse := func(raw string) (map[string][]string, bool) {
		request := httptest.NewRequest(http.MethodGet, "/x", nil)
		request.URL.RawQuery = raw
		values, ok := closedQuery(request, []string{"list"}, "one")
		return values, ok
	}
	values, ok := parse("one=a&list=b&list=c")
	if want := map[string][]string{"one": {"a"}, "list": {"b", "c"}}; !ok || !reflect.DeepEqual(values, want) {
		t.Fatalf("values = %v %t", values, ok)
	}
	if values, ok := parse(""); !ok || len(values) != 0 {
		t.Fatalf("empty query = %v %t", values, ok)
	}
	for _, raw := range []string{"one=a&one=b", "one=", "one", "list=", "list=b&list=", "one=%00", "list=b&list=c%00", "one=%ff", "list=%ff", "one=%zz", "one=a;list=b", "other=a", "One=a"} {
		if values, ok := parse(raw); ok || values != nil {
			t.Errorf("query %q admitted: %v", raw, values)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/x", nil)
	request.URL.ForceQuery = true
	if _, ok := closedQuery(request, nil); ok {
		t.Error("bare question mark admitted")
	}
}
