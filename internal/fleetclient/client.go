package fleetclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// Client sends one request per explicit operation. It never follows redirects,
// retries writes, persists credentials, or reports raw transport errors.
type Client struct {
	origin string
	token  string
	http   http.Client
}

func New(origin, token string, transport http.RoundTripper) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("server must be an HTTPS origin")
	}
	if token == "" || strings.IndexFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return nil, errors.New("invalid token file")
	}
	source := transport
	if source == nil {
		source = http.DefaultTransport
	}
	standard, ok := source.(*http.Transport)
	if !ok {
		return nil, errors.New("fleet client requires a standard HTTP transport")
	}
	template := standard.Clone()
	template.DisableKeepAlives = true
	template.ForceAttemptHTTP2 = false
	template.Protocols = new(http.Protocols)
	template.Protocols.SetHTTP1(true)
	if template.TLSClientConfig == nil {
		template.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		template.TLSClientConfig = template.TLSClientConfig.Clone()
	}
	template.TLSClientConfig.NextProtos = []string{"http/1.1"}
	template.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return &Client{origin: u.Scheme + "://" + u.Host, token: token, http: http.Client{Transport: singleAttemptTransport{template: template}, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type APIError struct {
	Scope          string
	Status         int
	Code           string
	RetryAfter     string
	ResourceKey    string
	SourceRevision string
	// AdoptableKeys lists the Git keys a refused plan could adopt, comma-separated.
	AdoptableKeys string `json:",omitempty"`
	// Cause is the server's reason for refusing a plan or an apply.
	Cause string `json:",omitempty"`
}

func (e APIError) Error() string {
	message := fmt.Sprintf("HTTP %d error=%s retry-after=%s resource-key=%s source-revision=%s required-scope=%s", e.Status, strconv.QuoteToASCII(e.Code), strconv.QuoteToASCII(e.RetryAfter), strconv.QuoteToASCII(e.ResourceKey), strconv.QuoteToASCII(e.SourceRevision), strconv.QuoteToASCII(e.Scope))
	if e.Cause != "" {
		message += " cause=" + strconv.QuoteToASCII(e.Cause)
	}
	if e.AdoptableKeys != "" {
		message += " adoptable-keys=" + strconv.QuoteToASCII(e.AdoptableKeys)
	}
	return message
}

var adoptableKey = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

func (c *Client) post(ctx context.Context, route string, body any, key string, out any) error {
	bounds, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil || uint64(len(raw)) > bounds.TransportBytes {
		return errors.New("request exceeds contract")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+"/api/v1/fleet-config/"+route, bytes.NewReader(raw))
	if err != nil {
		return errors.New("request unavailable")
	}
	request.GetBody = nil
	request.Close = true
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return errors.New("fleet API transport failed")
	}
	defer func() { _ = response.Body.Close() }()
	maximum := bounds.TransportBytes
	if route == "plan" {
		maximum = bounds.SavedPlanBytes()
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(maximum)+1)) // #nosec G115 -- the limits loader validates every bound below MaxInt64.
	if err != nil || uint64(len(data)) > maximum {
		return errors.New("invalid fleet API response")
	}
	if response.StatusCode != http.StatusOK {
		var failure struct {
			Error          string `json:"error"`
			Cause          string `json:"cause"`
			ResourceKey    string `json:"resourceKey"`
			SourceRevision string `json:"sourceRevision"`
			Adoptable      []struct {
				Key string `json:"key"`
			} `json:"adoptable"`
		}
		// Never echo unknown bodies or arbitrary messages (an upstream may reflect a
		// bearer). Report only the closed server error vocabulary, and the reason
		// the server gives with a refused plan or apply.
		_ = json.Unmarshal(data, &failure)
		switch failure.Error {
		case "unauthorized", "forbidden", "owner-required", "insufficient-scope", "rate-limited", "invalid-request", "not-found", "instance-mismatch", "identity-kind-conflict", "unrepresentable-resource", "unavailable", "export-round-trip-conflict", "stale-plan", "plan-expired", "idempotency-conflict", "resource-in-use", "resource-conflict", "apply-conflict", "code-owned":
		default:
			failure.Error = "request-refused"
		}
		retry := ""
		if value := response.Header.Get("Retry-After"); uint64(len(value)) <= bounds.GeneralStringUTF8Bytes {
			if _, e := strconv.ParseUint(value, 10, 64); e == nil {
				retry = value
			} else if _, e := http.ParseTime(value); e == nil {
				retry = value
			}
		}
		result := APIError{Status: response.StatusCode, Code: failure.Error, RetryAfter: retry, Scope: "fleet-config:" + route}
		if failure.Error == "unrepresentable-resource" {
			keys := []string{}
			for _, group := range failure.Adoptable {
				if uint64(len(group.Key)) <= bounds.ResourceKeyASCIIBytes && adoptableKey.MatchString(group.Key) {
					keys = append(keys, group.Key)
				}
			}
			result.AdoptableKeys = strings.Join(keys, ",")
		}
		explained := failure.Error == "unrepresentable-resource" && response.StatusCode == http.StatusUnprocessableEntity || failure.Error == "owner-required" && response.StatusCode == http.StatusForbidden
		if explained && uint64(len(failure.Cause)) <= bounds.GeneralStringUTF8Bytes && !strings.Contains(failure.Cause, c.token) {
			result.Cause = failure.Cause
		}
		if failure.Error == "code-owned" {
			key, revision, ok := ownershipFailure(response, data)
			if ok {
				result.ResourceKey = key
				result.SourceRevision = revision
			} else {
				result.Code = "request-refused"
			}
		}
		return result
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid fleet API response")
	}
	return nil
}
func (c *Client) Export(ctx context.Context, request fleetconfig.ExportRequest) (fleetconfig.ExportResponse, error) {
	var response fleetconfig.ExportResponse
	raw, err := json.Marshal(request)
	if err != nil {
		return response, err
	}
	if _, err = fleetconfig.DecodeExportRequest(raw); err != nil {
		return response, err
	}
	err = c.post(ctx, "export", request, "", &response)
	if err != nil {
		return response, err
	}
	bundle, err := Validate(fleetconfig.PlanRequest{Root: response.Root, Files: response.Files})
	if err != nil || response.APIVersion != fleetconfig.APIVersion || bundle.BundleDigest != response.BundleDigest || bundle.Fleet.SourceRevision != request.SourceRevision {
		return fleetconfig.ExportResponse{}, errors.New("invalid exported bundle")
	}
	return response, nil
}

type ReviewedPlan struct {
	Bundle fleetconfig.PlanRequest `json:"bundle"`
	Plan   fleetconfig.Plan        `json:"plan"`
	// ADEDefinitions is the server's note on a plan from Git. It is not reviewed
	// content, so it is not part of the plan file.
	ADEDefinitions []fleetconfig.GitADEDefinition `json:"-"`
	// EnvironmentDifferences is how preprod and prod differ in Git, on the same terms.
	EnvironmentDifferences []fleetconfig.GitEnvironmentDifference `json:"-"`
	// AssignmentEffects is how far the changed assignments reach, on the same terms.
	AssignmentEffects []fleetconfig.GitAssignmentEffect `json:"-"`
}

func (c *Client) Plan(ctx context.Context, request fleetconfig.PlanRequest) (ReviewedPlan, error) {
	var result ReviewedPlan
	bundle, err := Validate(request)
	if err != nil {
		return result, err
	}
	result.Bundle = request
	if err = c.post(ctx, "plan", request, "", &result.Plan); err != nil {
		return ReviewedPlan{}, err
	}
	if result.Plan.APIVersion != fleetconfig.APIVersion || result.Plan.BundleDigest != bundle.BundleDigest || result.Plan.SourceRevision != bundle.Fleet.SourceRevision || result.Plan.Instance != bundle.Fleet.Instance {
		return ReviewedPlan{}, errors.New("plan does not match bundle")
	}
	if _, err = result.applyBody(result.Plan.PlanDigest); err != nil {
		return ReviewedPlan{}, err
	}
	return result, nil
}

// PlanGit plans the server's own saved repository and environment. The server
// renders the bundle, so there is no local tree to compare it with. adopt names
// the Git keys whose same-named existing groups the plan binds.
func (c *Client) PlanGit(ctx context.Context, adopt ...string) (ReviewedPlan, error) {
	var response fleetconfig.GitPlan
	request := map[string]any{"source": "connection"}
	if len(adopt) > 0 {
		request["adopt"] = adopt
	}
	if err := c.post(ctx, "plan", request, "", &response); err != nil {
		return ReviewedPlan{}, err
	}
	result := ReviewedPlan{Bundle: response.Bundle, Plan: response.Plan, ADEDefinitions: response.ADEDefinitions, EnvironmentDifferences: response.EnvironmentDifferences, AssignmentEffects: response.AssignmentEffects}
	if err := result.Validate(); err != nil {
		return ReviewedPlan{}, err
	}
	return result, nil
}
func (p ReviewedPlan) applyBody(digest string) (map[string]any, error) {
	if err := verifyPlan(p.Plan); err != nil {
		return nil, err
	}
	bundle, err := Validate(p.Bundle)
	if err != nil || digest == "" || digest != p.Plan.PlanDigest || bundle.BundleDigest != p.Plan.BundleDigest || bundle.Fleet.SourceRevision != p.Plan.SourceRevision || bundle.Fleet.Instance != p.Plan.Instance || p.Plan.APIVersion != fleetconfig.APIVersion {
		return nil, errors.New("reviewed plan does not match bundle and explicit digest")
	}
	body := map[string]any{"root": p.Bundle.Root, "files": p.Bundle.Files, "planDigest": digest, "bundleDigest": p.Plan.BundleDigest, "sourceRevision": p.Plan.SourceRevision, "expiresAt": p.Plan.ExpiresAt}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if _, err = fleetconfig.DecodeApplyRequest(raw); err != nil {
		return nil, err
	}
	return body, nil
}
func (c *Client) Apply(ctx context.Context, p ReviewedPlan, digest, key string) (fleetconfig.ApplyReceipt, error) {
	var receipt fleetconfig.ApplyReceipt
	if !fleetconfig.ValidIdempotencyKey(key) {
		return receipt, errors.New("invalid idempotency key file")
	}
	body, err := p.applyBody(digest)
	if err != nil {
		return receipt, err
	}
	err = c.post(ctx, "apply", body, key, &receipt)
	if err != nil {
		return receipt, err
	}
	if receipt.APIVersion != fleetconfig.APIVersion || receipt.PlanDigest != digest || receipt.BundleDigest != p.Plan.BundleDigest || receipt.SourceRevision != p.Plan.SourceRevision || receipt.Instance != p.Plan.Instance || receipt.TokenScope != "fleet-config:apply" {
		return fleetconfig.ApplyReceipt{}, errors.New("receipt does not match reviewed plan")
	}
	return receipt, nil
}

// HumanPlan always quotes untrusted strings as ASCII, including canonical
// before/after documents. Terminal controls and bidi marks cannot change layout.
func HumanPlan(w io.Writer, p fleetconfig.Plan) error {
	if _, err := fmt.Fprintf(w, "source-revision %s\nbundle-digest %s\nplan-digest %s\n", strconv.QuoteToASCII(p.SourceRevision), strconv.QuoteToASCII(p.BundleDigest), strconv.QuoteToASCII(p.PlanDigest)); err != nil {
		return err
	}
	for _, entry := range p.Entries {
		if _, err := fmt.Fprintf(w, "%s %s %s %s\n  before %s\n  after  %s\n", strconv.QuoteToASCII(entry.Action), strconv.QuoteToASCII(entry.Kind), strconv.QuoteToASCII(entry.Key), strconv.QuoteToASCII(entry.Path), strconv.QuoteToASCII(string(entry.Before)), strconv.QuoteToASCII(string(entry.After))); err != nil {
			return err
		}
		for _, removed := range entry.RemovedEntries {
			if _, err := fmt.Fprintf(w, "  remove %s %s\n", strconv.QuoteToASCII(removed.Kind), strconv.QuoteToASCII(removed.Value)); err != nil {
				return err
			}
		}
		if err := humanMembers(w, entry.Members); err != nil {
			return err
		}
		for _, note := range entry.Notes {
			text, known := planNotes[note]
			if !known {
				text = strconv.QuoteToASCII(note)
			}
			if _, err := fmt.Fprintf(w, "  note %s\n", text); err != nil {
				return err
			}
		}
	}
	return nil
}

var planNotes = map[string]string{
	fleetconfig.NoteLaterMembership:       "BrewMDM works out which devices belong to this group after you apply the plan.",
	fleetconfig.NoteLaterAppRemovals:      "This plan cannot list the apps that this group's new rule may remove later. A device that no longer matches the rule can lose an App Store app assigned to the group.",
	fleetconfig.NoteRequirementAddedAgain: "The package it needs first was retired and added again. This moves the requirement to the entry added again.",
}

func humanMembers(w io.Writer, members *fleetconfig.PlanMembers) error {
	if members == nil {
		return nil
	}
	for _, change := range []struct {
		word    string
		serials []string
	}{{"join", members.Joining}, {"leave", members.Leaving}, {"waiting", members.Waiting}, {"ambiguous", members.Ambiguous}, {"reported by the agent only", members.AgentOnly}} {
		for _, serial := range change.serials {
			if _, err := fmt.Fprintf(w, "  %s %s\n", change.word, strconv.QuoteToASCII(serial)); err != nil {
				return err
			}
		}
	}
	if members.LeavingUnidentified > 0 {
		if _, err := fmt.Fprintf(w, "  leave %d without a usable serial number\n", members.LeavingUnidentified); err != nil {
			return err
		}
	}
	for _, removal := range members.AppRemovals {
		app := strconv.QuoteToASCII(removal.BundleIdentifier)
		for _, serial := range removal.SerialNumbers {
			if _, err := fmt.Fprintf(w, "  remove-app %s from %s\n", app, strconv.QuoteToASCII(serial)); err != nil {
				return err
			}
		}
		if removal.Unidentified > 0 {
			if _, err := fmt.Fprintf(w, "  remove-app %s from %d without a usable serial number\n", app, removal.Unidentified); err != nil {
				return err
			}
		}
	}
	if len(members.Joining)+len(members.Leaving)+members.LeavingUnidentified == 0 {
		return nil
	}
	_, err := fmt.Fprintln(w, "  note This plan does not list apps that a dynamic group may remove later because its rule uses this group.")
	return err
}

// HumanADEDefinitions reports what a plan from Git leaves out or is waiting for.
func HumanADEDefinitions(w io.Writer, definitions []fleetconfig.GitADEDefinition) error {
	for _, definition := range definitions {
		if _, err := fmt.Fprintf(w, "ade-definition %s state=%s cause=%s\n", strconv.QuoteToASCII(definition.Key), strconv.QuoteToASCII(definition.State), strconv.QuoteToASCII(definition.Cause)); err != nil {
			return err
		}
	}
	return nil
}

// HumanAssignmentEffects reports the devices each changed package or App Store
// assignment reaches, and the licences an app lacks.
func HumanAssignmentEffects(w io.Writer, effects []fleetconfig.GitAssignmentEffect) error {
	count := func(value *int) string {
		if value == nil {
			return "unknown"
		}
		return strconv.Itoa(*value)
	}
	for _, effect := range effects {
		if _, err := fmt.Fprintf(w, "assignment-effect %s key=%s devices=%s", strconv.QuoteToASCII(effect.Kind), strconv.QuoteToASCII(effect.Key), count(effect.Devices)); err != nil {
			return err
		}
		licences := "\n"
		if effect.Kind == "AppStoreAssignment" {
			licences = " licences-short=" + count(effect.LicencesShort) + "\n"
		}
		if _, err := io.WriteString(w, licences); err != nil {
			return err
		}
	}
	return nil
}

// HumanEnvironmentDifferences reports how preprod and prod differ in Git.
func HumanEnvironmentDifferences(w io.Writer, differences []fleetconfig.GitEnvironmentDifference) error {
	document := func(canonical []byte) string {
		if canonical == nil {
			return "none"
		}
		return strconv.QuoteToASCII(string(canonical))
	}
	for _, difference := range differences {
		if _, err := fmt.Fprintf(w, "environment-difference %s key=%s\n  preprod: %s\n  prod: %s\n", strconv.QuoteToASCII(difference.Kind),
			strconv.QuoteToASCII(difference.Key), document(difference.Preprod), document(difference.Prod)); err != nil {
			return err
		}
	}
	return nil
}

// A fresh owned HTTP/1 transport has no reused connection on which Go may
// retry. HTTP/2 is not negotiated: its REFUSED_STREAM/GOAWAY retry path is
// therefore unavailable. Clearing GetBody is additional replay prevention.
type singleAttemptTransport struct{ template *http.Transport }

func (t singleAttemptTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport := t.template.Clone()
	defer transport.CloseIdleConnections()
	return transport.RoundTrip(request)
}
