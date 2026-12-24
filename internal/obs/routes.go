package obs

// RouteVocabulary is an immutable set of startup-mounted route templates.
// Construct it from router metadata, never from an incoming request's URL.
// The zero value accepts only the empty (unmatched request) route.
type RouteVocabulary struct {
	templates map[Route]struct{}
}

func NewRouteVocabulary(patterns []string) RouteVocabulary {
	routes := RouteVocabulary{templates: make(map[Route]struct{}, len(patterns))}
	for _, pattern := range patterns {
		routes.templates[Route(pattern)] = struct{}{}
	}
	return routes
}

// Lookup returns only mounted templates. An unmatched request has the bounded
// empty route; it must never fall back to the incoming path.
func (routes *RouteVocabulary) Lookup(pattern string) Route {
	route := Route(pattern)
	if _, ok := routes.templates[route]; ok {
		return route
	}
	return ""
}

func (routes *RouteVocabulary) contains(route Route) bool {
	if route == "" {
		return true
	}
	_, ok := routes.templates[route]
	return ok
}
