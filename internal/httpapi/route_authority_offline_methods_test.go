package httpapi

import (
	"maps"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestRouteAuthorityOfflinePreservesExplicitMethods(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	inert := func(http.ResponseWriter, *http.Request) { t.Fatal("route inspection served a request") }
	router.Route("/fixture", func(group chi.Router) {
		group.Connect("/explicit", inert)
		group.Head("/explicit", inert)
		group.HandleFunc("/all-methods", inert)
	})
	want := map[string]bool{
		"CONNECT /fixture/explicit": true,
		"HEAD /fixture/explicit":    true,
		"ANY /fixture/all-methods":  true,
	}
	if got := walkManifestRouter(t, router); !maps.Equal(got, want) {
		t.Fatalf("method inventory = %v, want %v; explicit methods must not collapse to ANY", got, want)
	}
}
