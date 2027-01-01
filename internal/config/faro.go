package config

import (
	"errors"
	"regexp"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Faro contains only validated browser settings. The zero value sends nothing.
type Faro struct {
	collectorURL   string
	origin         string
	Environment    obs.Environment
	ReleaseVersion string
	ReplayEnabled  bool
}

// CollectorURL is the public ingestion URL for the console document only.
func (f Faro) CollectorURL() string { return f.collectorURL }

// Origin is the exact HTTPS source allowed by the console's connect-src directive.
func (f Faro) Origin() string { return f.origin }

func (f Faro) String() string   { return f.origin }
func (f Faro) GoString() string { return f.origin }

// Match the entire URL without decoding or normalising it. The captured origin
// goes into an HTTP header, so only a single hosted collector label is allowed.
var faroCollector = regexp.MustCompile(`^(https://(faro-collector-[a-z0-9]+(-[a-z0-9]+)*)\.grafana\.net)/collect/[A-Za-z0-9_-]+$`)

// LoadFaro binds the console to the same environment label as server telemetry.
func LoadFaro(lookup LookupEnv, environment obs.Environment) (Faro, error) {
	const collectorKey = "BREWMDM_FARO_COLLECTOR_URL"
	const replayKey = "BREWMDM_FARO_REPLAY_ENABLED"
	collector, _ := lookup(collectorKey)
	replay, set := lookup(replayKey)
	if set && replay != "true" && replay != "false" {
		return Faro{}, invalid(replayKey, obs.CauseConfigBoolean, errors.New(replayKey+" must be true or false"))
	}
	if collector == "" {
		if replay == "true" {
			return Faro{}, invalid(replayKey, obs.CauseConfigEnablement, errors.New(replayKey+" requires "+collectorKey))
		}
		return Faro{}, nil
	}
	match := faroCollector.FindStringSubmatch(collector)
	if match == nil || len(match[2]) > 63 { // DNS label limit, RFC 1035 section 2.3.4.
		return Faro{}, invalid(collectorKey, obs.CauseConfigProviderURL, errors.New(collectorKey+" must be a hosted Grafana Faro collector URL"))
	}
	return Faro{collectorURL: collector, origin: match[1], Environment: environment, ReplayEnabled: replay == "true"}, nil
}
