package fleetconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// GitSource names a GitHub repository, never a URL or a credential.
type GitSource struct {
	Repository  string `json:"repository"`
	Ref         string `json:"ref"`
	Environment string `json:"environment"`
	Layout      string `json:"layout,omitempty"`
}

const portableGitLayout = "portable"

// DecodeGitSource recognises only the closed repository variant of a plan request.
func DecodeGitSource(raw []byte) (GitSource, bool) {
	var s GitSource
	if !boundsAvailable() || uint64(len(raw)) > fleetBounds.GeneralStringUTF8Bytes {
		return GitSource{}, false
	}
	parsed, err := parseJSON(raw)
	if err != nil {
		return GitSource{}, false
	}
	fields, err := object(parsed, []string{"repository", "ref", "environment"}, "layout")
	if err != nil || decodeValue(fields, &s) != nil {
		return GitSource{}, false
	}
	if layout, present := fields["layout"]; present && layout != portableGitLayout {
		return GitSource{}, false
	}
	return s, s.valid()
}

func (s GitSource) valid() bool {
	return runtimesettings.ValidGitRepository(s.Repository) && runtimesettings.ValidGitRef(s.Ref) && runtimesettings.ValidGitEnvironment(s.Environment) && (s.Layout == "" || s.Layout == portableGitLayout)
}

// GitComparison deliberately projects actions and fingerprints, not raw rules,
// device identities or an apply-ready plan.
type GitComparison struct {
	GitSource
	Commit              string     `json:"commit"`
	ObservedAt          string     `json:"observedAt"`
	BundleDigest        string     `json:"bundleDigest"`
	ObservedStateDigest string     `json:"observedStateDigest"`
	Groups              []GitGroup `json:"groups"`
}

// GitGroup compares whole resources at the same commit. An empty digest means
// unmanaged, not absent. Only an explicit absent resource can propose deletion.
type GitGroup struct {
	Key     string    `json:"key"`
	Preprod GitIntent `json:"preprod"`
	Prod    GitIntent `json:"prod"`
	Action  string    `json:"action"`
}

// GitIntent identifies which file supplied the canonical resource.
type GitIntent struct {
	State  string `json:"state"`
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

// gitSourceError is an unavailable source, with the reason a refresh records.
type gitSourceError struct{ cause string }

func (gitSourceError) Error() string { return "unavailable" }
func (gitSourceError) Unwrap() error { return failure("unavailable") }

// gitStatusCause reads GitHub's refusals. A spent rate limit is a 429, or a 403
// that says no request is left.
func gitStatusCause(resp *http.Response) string {
	switch {
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-Ratelimit-Remaining") == "0":
		return GitRefreshRateLimited
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return GitRefreshAccessRefused
	default:
		return GitRefreshUnreachable
	}
}

type gitLayer map[string]Document

func readGitFile(raw []byte, path, kind string, limits Limits) (gitLayer, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if !transportDelimiter(decoder, '[') {
		return nil, invalid()
	}
	layer := gitLayer{}
	for decoder.More() {
		var data json.RawMessage
		if uint64(len(layer)) >= fleetBounds.ResourceFiles || decoder.Decode(&data) != nil {
			return nil, invalid()
		}
		r, err := resourceFromBytes(data)
		if err != nil || r.Kind != kind || !portableGitKey(r.Key) {
			return nil, invalid()
		}
		if _, duplicate := layer[r.Key]; duplicate {
			return nil, invalid()
		}
		r, canonical, err := CanonicalizeResource(r, limits)
		if err != nil {
			return nil, err
		}
		// Endpoint identifiers belong to one installation, so Git names serials.
		if _, bySerial := serialSpec(r); r.Kind == staticGroup && r.DesiredState == "present" && !bySerial {
			return nil, invalid()
		}
		layer[r.Key] = Document{Resource: r, Canonical: canonical, Path: path}
	}
	if !transportDelimiter(decoder, ']') {
		return nil, invalid()
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid()
	}
	return layer, nil
}

func (layer gitLayer) intent(key string) GitIntent {
	d, ok := layer[key]
	if !ok {
		return GitIntent{State: "unmanaged"}
	}
	return GitIntent{State: d.Resource.DesiredState, Path: d.Path, Digest: hashHex(d.Canonical)}
}

func (s GitSource) fetch(ctx context.Context, transport http.RoundTripper, limits Limits) (string, map[string]gitLayer, error) {
	files := groupGitFiles
	if s.Layout == portableGitLayout {
		files = portableGitFiles
	}
	return s.fetchFiles(ctx, transport, "", files, limits)
}

// fetchFiles sends the token, when there is one, only to GitHub's own API: the
// origin is fixed and redirects are not followed.
func (s GitSource) fetchFiles(ctx context.Context, transport http.RoundTripper, token string, files []gitFile, limits Limits) (string, map[string]gitLayer, error) {
	if !boundsAvailable() || !s.valid() {
		return "", nil, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(fleetBounds.DomainReadTimeoutSeconds)*time.Second) // #nosec G115 -- bounded by the limits authority.
	defer cancel()
	api := newGitHubAPI(transport, s.Repository, token)
	get := func(path, accept string) ([]byte, error) {
		return api.get(ctx, path, accept)
	}
	raw, err := get("/commits/"+url.PathEscape(s.Ref), "application/vnd.github.sha")
	if errors.Is(err, errGitFileMissing) {
		err = gitSourceError{cause: GitRefreshNotFound}
	}
	if err != nil {
		return "", nil, err
	}
	commit := strings.TrimSpace(string(raw))
	if !validSourceRevision(commit) {
		return "", nil, failure("unavailable")
	}
	layers, err := fetchGitLayers(get, commit, files, limits)
	return commit, layers, err
}

func (layer gitLayer) scope() Scope {
	if len(layer) == 0 {
		return Scope{Mode: "partial", Kinds: []string{"DynamicGroup"}}
	}
	// Key scope also detects collisions with resources of another kind.
	return Scope{Mode: "partial", Keys: slices.Sorted(maps.Keys(layer))}
}

func (layer gitLayer) bundle(instance, commit string, limits Limits, adopt []AdoptRef) (ValidatedBundle, error) {
	root := Fleet{APIVersion: APIVersion, Kind: "Fleet", Instance: instance, SourceRevision: commit, Scope: layer.scope(), Resources: []ResourceRef{}, Adopt: adopt}
	in := Input{Root: File{Path: "fleet.json"}}
	for _, key := range root.Scope.Keys {
		d := layer[key]
		path := ResourceDirectory(d.Resource.Kind) + "/" + key + ".json"
		root.Resources = append(root.Resources, ResourceRef{Path: path, SHA256: hashHex(d.Canonical)})
		in.Files = append(in.Files, File{Path: path, Content: d.Canonical})
	}
	raw, err := CanonicalJSON(root)
	if err != nil {
		return ValidatedBundle{}, err
	}
	in.Root.Content = raw
	return (Codec{Limits: limits}).DecodeAndCanonicalize(in)
}

// CompareGit uses the same read authority and repeatable-read planner as a
// supplied bundle. No transaction is held open across the four source GETs.
func (service *Service) CompareGit(ctx context.Context, session *auth.Session, source GitSource, transport http.RoundTripper) (GitComparison, error) {
	if source.Layout != "" {
		return GitComparison{}, invalid()
	}
	commit, layers, err := source.fetch(ctx, transport, service.limits)
	if err != nil {
		return GitComparison{}, err
	}
	var plan Plan
	err = service.read(ctx, session, authz.FleetConfigPlan, func(ctx context.Context, q Queryer) error {
		var err error
		_, plan, err = service.planGitLayer(ctx, q, layers[source.Environment], commit, nil)
		return err
	})
	if err != nil {
		return GitComparison{}, err
	}
	result := GitComparison{GitSource: source, Commit: commit, ObservedAt: plan.GeneratedAt, BundleDigest: plan.BundleDigest, ObservedStateDigest: plan.ObservedStateDigest, Groups: []GitGroup{}}
	actions := map[string]string{}
	for _, e := range plan.Entries {
		actions[e.Key] = e.Action
	}
	union := maps.Clone(layers["preprod"])
	maps.Copy(union, layers["prod"])
	for _, key := range slices.Sorted(maps.Keys(union)) {
		action := actions[key]
		if action == "" {
			action = "unmanaged"
		}
		result.Groups = append(result.Groups, GitGroup{Key: key, Preprod: layers["preprod"].intent(key), Prod: layers["prod"].intent(key), Action: action})
	}
	return result, nil
}

func (service *Service) planGitLayer(ctx context.Context, q Queryer, layer gitLayer, commit string, adopt []AdoptRef) (ValidatedBundle, Plan, error) {
	docs := make([]Document, 0, len(layer))
	for _, doc := range layer {
		docs = append(docs, doc)
	}
	adapter := SameSnapshotAdapter{Validator: Codec{Limits: service.limits}, Loader: PostgresLoader{Documents: docs, Adopt: adopt}, Planner: Planner{}}
	snapshot, err := adapter.load(ctx, q, layer.scope(), service.limits)
	if err != nil {
		return ValidatedBundle{}, Plan{}, err
	}
	bundle, err := layer.bundle(snapshot.Instance, commit, service.limits, adopt)
	if err != nil {
		return ValidatedBundle{}, Plan{}, err
	}
	plan, err := adapter.Planner.PlanSnapshot(ctx, snapshot, bundle)
	return bundle, plan, err
}

type gitHubAPI struct {
	client            *http.Client
	repository, token string
}

func newGitHubAPI(transport http.RoundTripper, repository, token string) gitHubAPI {
	return gitHubAPI{client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, repository: repository, token: token}
}

func (api gitHubAPI) get(ctx context.Context, path, accept string) ([]byte, error) {
	return api.call(ctx, http.MethodGet, path, accept, nil, http.StatusOK)
}

func (api gitHubAPI) call(ctx context.Context, method, path, accept string, body io.Reader, want int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://api.github.com/repos/"+api.repository+path, body)
	if err != nil {
		return nil, invalid()
	}
	req.Header.Set("Accept", accept)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if api.token != "" {
		req.Header.Set("Authorization", "Bearer "+api.token)
	}
	resp, err := api.client.Do(req) // #nosec G704 -- fixed HTTPS origin, validated segments, no redirects.
	if err != nil {
		return nil, gitSourceError{cause: GitRefreshUnreachable}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errGitFileMissing
	}
	if resp.StatusCode != want {
		return nil, gitSourceError{cause: gitStatusCause(resp)}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(fleetBounds.ResourceBytes)+1)) // #nosec G115 -- bounded by the limits authority.
	if err != nil || uint64(len(data)) > fleetBounds.ResourceBytes {
		return nil, failure("unavailable")
	}
	return data, nil
}
