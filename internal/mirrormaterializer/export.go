package mirrormaterializer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// The offline mirror bundle contract is docs/offline-mirror-bundle.md. The export tool reads the
// export request the control plane wrote, fetches exactly the objects it lists from the origins it
// names, and writes a bundle. It resolves nothing and contacts no control plane.
const (
	exportRequestSchemaID  = "urn:brewmdm:protocol:homebrew-offline-mirror-request:v1"
	exportManifestSchemaID = "urn:brewmdm:protocol:homebrew-offline-mirror-manifest:v1"
	exportProtocolVersion  = 1

	// Object roles of the bundle manifest.
	RoleAPIDocument = "api-document"
	RoleOCIManifest = "oci-manifest"
	RoleBottleBlob  = "bottle-blob"

	exportTimestampLayout = "2006-01-02T15:04:05Z"
	bundleStagingName     = ".brewmdm-staging"
)

// ExportOptions are local operator policy. As for Run, the byte budget and deadline are mandatory
// and have no permissive default. The request file is read under the same byte budget.
type ExportOptions struct {
	RequestFile, BundleDirectory, CAFile string
	MaxArtefactBytes                     int64
	Timeout                              time.Duration
	// Now stamps exportedAt; time.Now when nil. Evidence only.
	Now func() time.Time
}

// Request members are declared in ascending key order so that encoding/json writes the canonical
// form the contract requires (RFC 8785 for these closed ASCII records).
type exportRequest struct {
	APIDocuments          []exportAPIDocument `json:"apiDocuments"`
	Cells                 []exportCell        `json:"cells"`
	ClientProfile         string              `json:"clientProfile"`
	Formulae              []exportFormula     `json:"formulae"`
	Generation            int64               `json:"generation"`
	InstanceID            string              `json:"instanceId"`
	MaterialisationPlanID string              `json:"materialisationPlanId"`
	PackageKind           string              `json:"packageKind"`
	ProtocolVersion       int                 `json:"protocolVersion"`
	RootFormulae          []string            `json:"rootFormulae"`
	SchemaID              string              `json:"schemaId"`
	Upstream              exportUpstream      `json:"upstream"`
	ValidUntil            string              `json:"validUntil"`
}

type exportAPIDocument struct {
	RequestPath string `json:"requestPath"`
	Role        string `json:"role"`
	SHA256      string `json:"sha256"`
}

type exportCell struct {
	Architecture string `json:"architecture"`
	BottleTag    string `json:"bottleTag"`
	Platform     string `json:"platform"`
}

type exportUpstream struct {
	APIOrigin      string `json:"apiOrigin"`
	ArtifactOrigin string `json:"artifactOrigin"`
}

type exportFormula struct {
	Bottles             []exportBottle `json:"bottles"`
	DeclaredLicence     string         `json:"declaredLicence"`
	Name                string         `json:"name"`
	RuntimeDependencies []string       `json:"runtimeDependencies"`
	Version             string         `json:"version"`
}

type exportBottle struct {
	Blob      exportObject `json:"blob"`
	BottleTag string       `json:"bottleTag"`
	Manifest  exportObject `json:"manifest"`
}

type exportObject struct {
	MaterialisationJobID string `json:"materialisationJobId"`
	RequestPath          string `json:"requestPath"`
	SHA256               string `json:"sha256"`
	UpstreamPath         string `json:"upstreamPath"`
}

type bundleManifest struct {
	Cells                 []exportCell    `json:"cells"`
	ClientProfile         string          `json:"clientProfile"`
	ExportedAt            string          `json:"exportedAt"`
	Generation            int64           `json:"generation"`
	InstanceID            string          `json:"instanceId"`
	Licences              []bundleLicence `json:"licences"`
	MaterialisationPlanID string          `json:"materialisationPlanId"`
	Objects               []bundleObject  `json:"objects"`
	ProtocolVersion       int             `json:"protocolVersion"`
	RequestDigest         string          `json:"requestDigest"`
	SchemaID              string          `json:"schemaId"`
}

type bundleLicence struct {
	DeclaredLicence string `json:"declaredLicence"`
	Name            string `json:"name"`
	Version         string `json:"version"`
}

type bundleObject struct {
	ByteLength int64  `json:"byteLength"`
	Role       string `json:"role"`
	SHA256     string `json:"sha256"`
}

// plannedObject is one distinct object to fetch.
type plannedObject struct {
	role, url, sha256 string
}

func canonicalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// requestDigest is the plan digest: unpadded base64url SHA-256 of the exact canonical bytes.
func requestDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func plainASCII(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

func lowerSHA256(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func strictlySorted[T any](items []T, key func(T) string) bool {
	return slices.IsSortedFunc(items, func(a, b T) int { return strings.Compare(key(a), key(b)) }) &&
		len(slices.CompactFunc(slices.Clone(items), func(a, b T) bool { return key(a) == key(b) })) == len(items)
}

// decodeExportRequest decodes the request with the strict decoder, validates it and refuses bytes
// that are not their own canonical form. A cask, or any member the contract does not define, is
// refused here, before any network use.
func decodeExportRequest(raw []byte) (exportRequest, error) {
	var request exportRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return exportRequest{}, errRefused
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return exportRequest{}, errRefused
	}
	canonical, err := canonicalJSON(request)
	if err != nil || !bytes.Equal(canonical, raw) {
		return exportRequest{}, errRefused
	}
	if err := validateExportRequest(request); err != nil {
		return exportRequest{}, err
	}
	return request, nil
}

func validateExportRequest(request exportRequest) error {
	if request.SchemaID != exportRequestSchemaID || request.ProtocolVersion != exportProtocolVersion ||
		request.PackageKind != "formula" || request.Generation <= 0 {
		return errRefused
	}
	if _, err := canonicalid.Read(request.MaterialisationPlanID); err != nil || !plainASCII(request.InstanceID) || !plainASCII(request.ClientProfile) {
		return errRefused
	}
	if parsed, err := time.Parse(exportTimestampLayout, request.ValidUntil); err != nil || parsed.UTC().Format(exportTimestampLayout) != request.ValidUntil {
		return errRefused
	}
	if request.APIDocuments == nil || request.Cells == nil || request.Formulae == nil || request.RootFormulae == nil ||
		len(request.Cells) == 0 || len(request.Formulae) == 0 || len(request.RootFormulae) == 0 {
		return errRefused
	}
	if !strictlySorted(request.Cells, func(c exportCell) string { return c.BottleTag }) ||
		!strictlySorted(request.APIDocuments, func(d exportAPIDocument) string { return d.RequestPath }) ||
		!strictlySorted(request.Formulae, func(f exportFormula) string { return f.Name }) ||
		!strictlySorted(request.RootFormulae, func(name string) string { return name }) {
		return errRefused
	}
	tags := map[string]bool{}
	for _, cell := range request.Cells {
		if !plainASCII(cell.BottleTag) || (cell.Platform != "macos" && cell.Platform != "linux") || (cell.Architecture != "arm64" && cell.Architecture != "x86_64") {
			return errRefused
		}
		tags[cell.BottleTag] = true
	}
	if _, err := parseOrigin(request.Upstream.APIOrigin); err != nil {
		return errRefused
	}
	if _, err := parseOrigin(request.Upstream.ArtifactOrigin); err != nil {
		return errRefused
	}
	for _, document := range request.APIDocuments {
		if !safeRelativePath(document.RequestPath) || !plainASCII(document.RequestPath) || !plainASCII(document.Role) || !lowerSHA256(document.SHA256) {
			return errRefused
		}
	}
	names := map[string]bool{}
	for _, formula := range request.Formulae {
		// A cask is never a formula: refuse any name that is not a plain formula name.
		if !plainASCII(formula.Name) || strings.HasPrefix(formula.Name, "cask/") || strings.Contains(formula.Name, "/cask/") ||
			!plainASCII(formula.Version) || !plainASCII(formula.DeclaredLicence) || formula.Bottles == nil || len(formula.Bottles) == 0 || formula.RuntimeDependencies == nil ||
			!strictlySorted(formula.RuntimeDependencies, func(name string) string { return name }) ||
			!strictlySorted(formula.Bottles, func(b exportBottle) string { return b.BottleTag }) {
			return errRefused
		}
		names[formula.Name] = true
		for _, bottle := range formula.Bottles {
			if !tags[bottle.BottleTag] {
				return errRefused
			}
			for _, object := range []exportObject{bottle.Manifest, bottle.Blob} {
				if _, err := canonicalid.Read(object.MaterialisationJobID); err != nil || !lowerSHA256(object.SHA256) ||
					!safeRelativePath(object.RequestPath) || !plainASCII(object.RequestPath) ||
					!strings.HasPrefix(object.UpstreamPath, "/") || !plainASCII(object.UpstreamPath) {
					return errRefused
				}
			}
		}
	}
	for _, name := range request.RootFormulae {
		if !names[name] {
			return errRefused
		}
	}
	for _, formula := range request.Formulae {
		for _, dependency := range formula.RuntimeDependencies {
			if !names[dependency] {
				return errRefused
			}
		}
	}
	return nil
}

// planObjects lists each distinct object once. The same digest under two roles is refused, as the
// manifest contract requires. Every URL is checked before the first download.
func planObjects(request exportRequest) ([]plannedObject, error) {
	byDigest := map[string]plannedObject{}
	apiOrigin, err := parseOrigin(request.Upstream.APIOrigin)
	if err != nil {
		return nil, err
	}
	artifactOrigin, err := parseOrigin(request.Upstream.ArtifactOrigin)
	if err != nil {
		return nil, err
	}
	add := func(role, endpoint, digest string) error {
		if _, err := parseURL(endpoint); err != nil {
			return err
		}
		if existing, ok := byDigest[digest]; ok {
			if existing.role != role {
				return errRefused
			}
			return nil
		}
		byDigest[digest] = plannedObject{role: role, url: endpoint, sha256: digest}
		return nil
	}
	for _, document := range request.APIDocuments {
		if err := add(RoleAPIDocument, apiOrigin+"/"+document.RequestPath, document.SHA256); err != nil {
			return nil, err
		}
	}
	for _, formula := range request.Formulae {
		for _, bottle := range formula.Bottles {
			if err := add(RoleOCIManifest, artifactOrigin+bottle.Manifest.UpstreamPath, bottle.Manifest.SHA256); err != nil {
				return nil, err
			}
			if err := add(RoleBottleBlob, artifactOrigin+bottle.Blob.UpstreamPath, bottle.Blob.SHA256); err != nil {
				return nil, err
			}
		}
	}
	planned := make([]plannedObject, 0, len(byDigest))
	for _, object := range byDigest {
		planned = append(planned, object)
	}
	slices.SortFunc(planned, func(a, b plannedObject) int { return strings.Compare(a.sha256, b.sha256) })
	return planned, nil
}

func exportClient(caFile string, maximum int64) (*http.Client, func(), error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true // upstream bytes are stored unmodified
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := readBoundedFile(caFile, maximum)
		if err != nil {
			return nil, nil, errRefused
		}
		pool, err := x509.SystemCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			return nil, nil, errRefused
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client, transport.CloseIdleConnections, nil
}

// Export writes one complete bundle to a new directory. Nothing is transformed: each object is
// stored under its SHA-256 and checked against the digest the request names while it streams. The
// manifest is written last. Any failure removes the directory this call created, so no manifest and
// no partial bundle remain, and a refused request makes no network call and creates nothing.
func Export(ctx context.Context, options ExportOptions) (result error) {
	if ctx == nil || !filepath.IsAbs(options.RequestFile) || !filepath.IsAbs(options.BundleDirectory) ||
		options.CAFile != "" && !filepath.IsAbs(options.CAFile) || options.MaxArtefactBytes <= 0 || options.Timeout <= 0 {
		return errRefused
	}
	raw, err := readBoundedFile(options.RequestFile, options.MaxArtefactBytes)
	if err != nil {
		return errRefused
	}
	request, err := decodeExportRequest(raw)
	if err != nil {
		return err
	}
	planned, err := planObjects(request)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(options.BundleDirectory); err == nil || !errors.Is(err, os.ErrNotExist) {
		return errRefused
	}
	client, closeIdle, err := exportClient(options.CAFile, options.MaxArtefactBytes)
	if err != nil {
		return err
	}
	defer closeIdle()
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()

	if err := os.Mkdir(options.BundleDirectory, 0o755); err != nil { // #nosec G301 -- a bundle is carried on media and read by the importer's user.
		return errRefused
	}
	complete := false
	defer func() {
		if !complete {
			// The directory was created by this call, so removing it removes only this export.
			if err := os.RemoveAll(options.BundleDirectory); err != nil && result == nil {
				result = errRefused
			}
		}
	}()
	root, err := os.OpenRoot(options.BundleDirectory)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(root)

	if err := writeBundleFile(root, "request.json", raw); err != nil {
		return err
	}
	objects := make([]bundleObject, 0, len(planned))
	for _, object := range planned {
		name := "objects/sha256/" + object.sha256
		if err := materialise(ctx, client, root, name, object.url, object.sha256, options.MaxArtefactBytes); err != nil {
			return errRefused
		}
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return errRefused
		}
		objects = append(objects, bundleObject{ByteLength: info.Size(), Role: object.role, SHA256: object.sha256})
	}
	if err := root.Remove(bundleStagingName); err != nil {
		return errRefused
	}
	now := time.Now
	if options.Now != nil {
		now = options.Now
	}
	manifest := bundleManifest{
		Cells: request.Cells, ClientProfile: request.ClientProfile, ExportedAt: now().UTC().Format(exportTimestampLayout),
		Generation: request.Generation, InstanceID: request.InstanceID, Licences: licencesOf(request),
		MaterialisationPlanID: request.MaterialisationPlanID, Objects: objects, ProtocolVersion: exportProtocolVersion,
		RequestDigest: requestDigest(raw), SchemaID: exportManifestSchemaID,
	}
	encoded, err := canonicalJSON(manifest)
	if err != nil {
		return errRefused
	}
	sum := sha256.Sum256(encoded)
	if err := writeBundleFile(root, "manifest.sha256", []byte(hex.EncodeToString(sum[:])+"\n")); err != nil {
		return err
	}
	// The manifest appears only here, complete, by one rename.
	if err := writeBundleFile(root, ".manifest.json.tmp", encoded); err != nil {
		return err
	}
	if err := root.Rename(".manifest.json.tmp", "manifest.json"); err != nil {
		return errRefused
	}
	if ctx.Err() != nil {
		return errRefused
	}
	complete = true
	return nil
}

func licencesOf(request exportRequest) []bundleLicence {
	licences := make([]bundleLicence, 0, len(request.Formulae))
	for _, formula := range request.Formulae {
		licences = append(licences, bundleLicence{DeclaredLicence: formula.DeclaredLicence, Name: formula.Name, Version: formula.Version})
	}
	return licences
}

func writeBundleFile(root *os.Root, name string, data []byte) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return errRefused
	}
	if _, err := file.Write(data); err != nil {
		closeQuietly(file)
		return errRefused
	}
	if err := file.Sync(); err != nil {
		closeQuietly(file)
		return errRefused
	}
	if err := file.Close(); err != nil {
		return errRefused
	}
	return nil
}

// VerifyBundleManifest checks manifest bytes against the request they were exported from: strict
// decoding, canonical form, copied members equal to the request, the request digest, objects sorted
// and unique by digest with one role each, and every object the request names listed exactly once.
// It reads no object bytes; the importer's digest and length checks do that.
func VerifyBundleManifest(requestBytes, manifestBytes []byte) error {
	request, err := decodeExportRequest(requestBytes)
	if err != nil {
		return err
	}
	var manifest bundleManifest
	decoder := json.NewDecoder(bytes.NewReader(manifestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return errRefused
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errRefused
	}
	if canonical, err := canonicalJSON(manifest); err != nil || !bytes.Equal(canonical, manifestBytes) {
		return errRefused
	}
	if manifest.SchemaID != exportManifestSchemaID || manifest.ProtocolVersion != exportProtocolVersion ||
		manifest.InstanceID != request.InstanceID || manifest.Generation != request.Generation ||
		manifest.MaterialisationPlanID != request.MaterialisationPlanID || manifest.ClientProfile != request.ClientProfile ||
		manifest.RequestDigest != requestDigest(requestBytes) || !slices.Equal(manifest.Cells, request.Cells) ||
		!slices.Equal(manifest.Licences, licencesOf(request)) || manifest.Objects == nil {
		return errRefused
	}
	if parsed, err := time.Parse(exportTimestampLayout, manifest.ExportedAt); err != nil || parsed.UTC().Format(exportTimestampLayout) != manifest.ExportedAt {
		return errRefused
	}
	if !strictlySorted(manifest.Objects, func(o bundleObject) string { return o.SHA256 }) {
		return errRefused
	}
	planned, err := planObjects(request)
	if err != nil || len(planned) != len(manifest.Objects) {
		return errRefused
	}
	for index, object := range manifest.Objects {
		if object.SHA256 != planned[index].sha256 || object.Role != planned[index].role || object.ByteLength < 0 {
			return errRefused
		}
	}
	return nil
}
