//go:build linux || darwin

package mirrormaterializer

import (
	"context"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// ReportOptions identify one imported generation and its retained bundle.
// CurrentRequestFiles must come from the trusted destination, not transfer
// media. They describe locally imported closures to compare, not live endpoint pins.
type ReportOptions struct {
	BundleDirectory, RequestDigest, MirrorBaseURL, MirrorDirectory string
	CurrentRequestFiles                                            []string
	MaxArtefactBytes                                               int64
	Timeout                                                        time.Duration
}

// RetentionRow is one verified object from the reported generation. Status
// describes local evidence; Disposition is what the report advises doing.
type RetentionRow struct {
	SHA256      string `json:"sha256"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	Disposition string `json:"disposition"`
}

// RetentionReport compares an imported generation with the supplied current
// requests, refusing the entire report if a request does not match its locally
// published tree. A digest used by any of their closures is referenced, even if
// served from a different generation path. The inventory's validity window
// also protects it from being treated as unreferenced by the report. Neither
// result is a substitute for live pin data or permission to remove an object.
func RetentionReport(ctx context.Context, options ReportOptions) ([]RetentionRow, error) {
	if ctx == nil || !filepath.IsAbs(options.BundleDirectory) || !filepath.IsAbs(options.MirrorDirectory) ||
		len(options.CurrentRequestFiles) == 0 || options.MaxArtefactBytes <= 0 || options.MaxArtefactBytes == math.MaxInt64 || options.Timeout <= 0 {
		return nil, errRefused
	}
	base, err := parseMirrorBase(options.MirrorBaseURL)
	if err != nil {
		return nil, errRefused
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	inventory, err := reportBundle(options, base)
	if err != nil {
		return nil, err
	}
	// Read and validate caller-supplied snapshots before taking the import lock.
	references, keep, err := readReportReferences(ctx, options, base, inventory)
	if err != nil {
		return nil, err
	}
	validUntil, err := time.Parse(exportTimestampLayout, inventory.request.ValidUntil)
	if err != nil {
		return nil, errRefused
	}
	if err := verifyReportInventory(ctx, options.MirrorDirectory, options.MaxArtefactBytes, inventory, references); err != nil {
		return nil, err
	}
	withinValidity := time.Now().Before(validUntil)
	rows := make([]RetentionRow, 0, len(inventory.objects))
	for _, object := range inventory.objects {
		status := "unreferenced-by-input"
		if keep[object.SHA256] {
			status = "referenced"
		} else if withinValidity {
			status = "within-validity-window"
		}
		// Expiry and missing local references do not establish that a live
		// assignment, operation or rollback no longer needs the object.
		rows = append(rows, RetentionRow{SHA256: object.SHA256, Role: object.Role, Status: status, Disposition: "retain"})
	}
	return rows, nil
}

func reportBundle(options ReportOptions, base *url.URL) (checkedBundle, error) {
	bundle, err := openImportDirectory(options.BundleDirectory)
	if err != nil {
		return checkedBundle{}, errRefused
	}
	defer closeQuietly(bundle)
	objects, err := openBundleDirectory(bundle, "objects")
	if err != nil {
		return checkedBundle{}, err
	}
	defer closeQuietly(objects)
	digests, err := openBundleDirectory(objects, "sha256")
	if err != nil {
		return checkedBundle{}, err
	}
	defer closeQuietly(digests)
	return checkBundle(bundle, digests, ImportOptions{RequestDigest: options.RequestDigest, MaxArtefactBytes: options.MaxArtefactBytes}, base)
}

func readReportRequest(name string, maximum int64, base *url.URL, instanceID string) (exportRequest, string, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return exportRequest{}, "", errRefused
	}
	dir, err := openImportDirectory(filepath.Dir(name))
	if err != nil {
		return exportRequest{}, "", errRefused
	}
	defer closeQuietly(dir)
	raw, err := readBundleFile(dir, filepath.Base(name), roleRequest, maximum)
	if err != nil {
		return exportRequest{}, "", err
	}
	request, _, err := checkRequest(raw, base)
	if err != nil || request.InstanceID != instanceID {
		return exportRequest{}, "", errRefused
	}
	return request, requestDigest(raw), nil
}

type reportGeneration struct {
	number int64
	files  map[string]string
}

func readReportReferences(ctx context.Context, options ReportOptions, base *url.URL, inventory checkedBundle) ([]reportGeneration, map[string]bool, error) {
	seen := map[int64]string{inventory.request.Generation: options.RequestDigest}
	var references []reportGeneration
	keep := map[string]bool{}
	for _, name := range options.CurrentRequestFiles {
		if ctx.Err() != nil {
			return nil, nil, errRefused
		}
		request, digest, err := readReportRequest(name, options.MaxArtefactBytes, base, inventory.request.InstanceID)
		if err != nil {
			return nil, nil, err
		}
		if prior, ok := seen[request.Generation]; ok && prior != digest {
			return nil, nil, errRefused
		}
		files, err := generationFiles(request, base)
		if err != nil {
			return nil, nil, err
		}
		if _, ok := seen[request.Generation]; !ok {
			references = append(references, reportGeneration{number: request.Generation, files: files})
			seen[request.Generation] = digest
		}
		for _, digest := range files {
			keep[digest] = true
		}
	}
	return references, keep, nil
}

func verifyReportInventory(ctx context.Context, mirrorDirectory string, maximum int64, inventory checkedBundle, references []reportGeneration) error {
	if ctx.Err() != nil {
		return errRefused
	}
	lengths := make(map[string]int64, len(inventory.objects))
	for _, object := range inventory.objects {
		lengths[object.SHA256] = object.ByteLength
	}
	mirror, err := openImportDirectory(mirrorDirectory)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(mirror)
	if !ownedImportDirectory(mirror, mirror, false) || !importLocalFilesystem(mirror) {
		return errRefused
	}
	workspace, err := exactImportDirectoryAt(mirror, importWorkspace)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(workspace)
	if !ownedImportDirectory(workspace, mirror, true) || ctx.Err() != nil {
		return errRefused
	}
	lock, err := lockImportWorkspace(workspace)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(lock)
	generations, err := exactImportDirectoryAt(mirror, GenerationsDirectory)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(generations)
	if !ownedImportDirectory(generations, mirror, false) {
		return errRefused
	}
	for _, reference := range references {
		if !verifyReportGeneration(ctx, generations, reference.number, reference.files, maximum) {
			return errRefused
		}
	}
	// Hold the reported generation from its tree check through the final
	// identity checks. The import lock only coordinates its own users.
	number := strconv.FormatInt(inventory.request.Generation, 10)
	generation, err := exactImportDirectoryAt(generations, number)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(generation)
	if !ownedImportDirectory(generation, generations, false) || !sameGeneration(ctx, generation, inventory.files, lengths, maximum) {
		return errRefused
	}
	current, err := openImportDirectory(mirrorDirectory)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(current)
	if ctx.Err() != nil || !sameImportIdentity(mirror, current) || !sameImportDirectoryAt(mirror, importWorkspace, workspace) ||
		!sameImportLock(workspace, lock) || !sameImportDirectoryAt(mirror, GenerationsDirectory, generations) ||
		!sameImportDirectoryAt(generations, number, generation) {
		return errRefused
	}
	return nil
}

func verifyReportGeneration(ctx context.Context, generations *os.File, number int64, files map[string]string, maximum int64) bool {
	name := strconv.FormatInt(number, 10)
	generation, err := exactImportDirectoryAt(generations, name)
	if err != nil {
		return false
	}
	defer closeQuietly(generation)
	return ownedImportDirectory(generation, generations, false) && sameGeneration(ctx, generation, files, nil, maximum) &&
		sameImportDirectoryAt(generations, name, generation)
}
