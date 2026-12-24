//go:build linux || darwin

package mirrormaterializer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

// OnlineReportOptions identify one customer directory that maps directly to an online HTTPS prefix.
type OnlineReportOptions struct {
	ControlPlane, CredentialFile, CAFile, MirrorBaseURL, MirrorDirectory string
	MaxArtefactBytes                                                     int64
	Timeout                                                              time.Duration
}

const (
	onlineScope     = "online-only"
	statusPinned    = "pinned"
	statusUnpinned  = "unpinned"
	statusUntracked = "untracked"
)

// ErrStaleMirrorReport means the observation is too old or ahead of the control-plane clock.
var ErrStaleMirrorReport = errors.New("mirror report is stale or from the future; run report again")

// OnlineReport lists what one authenticated observation knows. Prune acts on a
// saved report only after a fresh observation agrees.
type OnlineReport struct {
	Scope      string            `json:"scope"`
	Binding    string            `json:"binding"`
	ObservedAt time.Time         `json:"observedAt"`
	Objects    []OnlineReportRow `json:"objects"`
}

// OnlineReportRow describes a digest-named local object and its online pin status.
type OnlineReportRow struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
}

// PruneRow shows what prune did, or would do, with one object of the saved report.
type PruneRow struct {
	Name, Disposition string
	Reasons           []string
}

// ReportOnlineMirror hashes the objects in a flat online directory and reads fresh pins
// over the existing materialiser channel. It sends neither local paths nor object bytes.
func ReportOnlineMirror(ctx context.Context, options OnlineReportOptions) (OnlineReport, error) {
	control, err := parseOrigin(options.ControlPlane)
	mirror, mirrorErr := parseMirrorBase(options.MirrorBaseURL)
	if err != nil || mirrorErr != nil || ctx == nil || control == origin(mirror) || !filepath.IsAbs(options.CredentialFile) ||
		!filepath.IsAbs(options.MirrorDirectory) || options.CAFile != "" && !filepath.IsAbs(options.CAFile) ||
		options.Timeout <= 0 || options.MaxArtefactBytes <= 0 || options.MaxArtefactBytes == math.MaxInt64 {
		return OnlineReport{}, errRefused
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	limit := adminapi.MirrorRetentionLimitsV1().MaximumObjects
	names, err := scanOnlineObjects(ctx, options, limit)
	if err != nil {
		return OnlineReport{}, err
	}
	pins, err := fetchMirrorPins(ctx, options, control, limit)
	if err != nil {
		return OnlineReport{}, err
	}
	// This checksum detects accidentally pairing a report with different
	// flags or a different instance. It is not an authentication mechanism.
	input := strings.Join([]string{control, options.MirrorBaseURL, options.MirrorDirectory, pins.InstanceID}, "\x00")
	binding := sha256.Sum256([]byte(input))
	report := OnlineReport{Scope: onlineScope, Binding: hex.EncodeToString(binding[:]), ObservedAt: pins.ObservedAt, Objects: make([]OnlineReportRow, 0, len(names))}
	for _, name := range names {
		row := OnlineReportRow{Name: name, Status: statusUntracked, Reasons: []string{}}
		if reasons, known := pins.Objects[name]; known {
			row.Status, row.Reasons = statusUnpinned, reasons
			if len(reasons) > 0 {
				row.Status = statusPinned
			}
		}
		report.Objects = append(report.Objects, row)
	}
	return report, nil
}

// PruneMirror compares a saved report with a fresh one and removes, only when
// confirm is set, the objects both reports mark unpinned. The fresh pin list is
// read after the local scan and immediately before any removal, so an object
// pinned since the saved report is skipped and named. Untracked objects, objects
// absent from the saved report and every pinned object are never removed.
func PruneMirror(ctx context.Context, options OnlineReportOptions, filename string, confirm bool) ([]PruneRow, error) {
	if !filepath.IsAbs(filename) || filepath.Clean(filename) != filename {
		return nil, errRefused
	}
	maximum, err := retentionResponseBudget()
	if err != nil {
		return nil, err
	}
	raw, err := readBoundedFile(filename, maximum)
	var before OnlineReport
	limits := adminapi.MirrorRetentionLimitsV1()
	if err != nil || !decodeRetentionJSON(raw, &before) || !validOnlineReport(before, limits.MaximumObjects) {
		return nil, errRefused
	}
	fresh, err := ReportOnlineMirror(ctx, options)
	if err != nil {
		return nil, err
	}
	if before.Binding != fresh.Binding {
		return nil, errRefused
	}
	if age := fresh.ObservedAt.Sub(before.ObservedAt); age < 0 || age > limits.MaximumAge {
		return nil, ErrStaleMirrorReport
	}
	rows := make(map[string]OnlineReportRow, len(fresh.Objects))
	for _, row := range fresh.Objects {
		rows[row.Name] = row
	}
	result := make([]PruneRow, 0, len(before.Objects))
	var removable []int
	for _, original := range before.Objects {
		current := rows[original.Name]
		row := PruneRow{Name: original.Name, Reasons: []string{}}
		switch {
		case current.Status == statusPinned:
			row.Disposition, row.Reasons = DispositionSkipPinned, current.Reasons
		case original.Status == statusPinned:
			row.Disposition, row.Reasons = DispositionSkipPinned, original.Reasons
		case current.Name == "":
			row.Disposition = DispositionSkipMissing
		case original.Status != statusUnpinned || current.Status != statusUnpinned:
			row.Disposition = DispositionSkipUntracked
		default:
			row.Disposition = DispositionWouldRemove
			removable = append(removable, len(result))
		}
		result = append(result, row)
	}
	if !confirm || len(removable) == 0 {
		return result, nil
	}
	return result, removeUnpinned(ctx, options.MirrorDirectory, result, removable)
}

// Prune dispositions, one per object in the saved report.
const (
	DispositionSkipPinned    = "skip-pinned"
	DispositionSkipMissing   = "skip-missing"
	DispositionSkipUntracked = "skip-untracked"
	DispositionWouldRemove   = "would-remove"
	DispositionRemoved       = "removed"
)

// removeUnpinned unlinks each named regular file relative to the held mirror
// directory, never following a link. It stops at the first failure; rows
// already removed say so.
func removeUnpinned(ctx context.Context, directory string, rows []PruneRow, removable []int) error {
	dir, err := openImportDirectory(directory)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(dir)
	if !outsideOfflineAncestors(dir) {
		return errRefused
	}
	for _, index := range removable {
		name := rows[index].Name
		if _, ok := mirrormaterialization.MirrorObjectDigest(name); !ok || ctx.Err() != nil {
			return errRefused
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(importFD(dir), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return errRefused
		}
		if err := unix.Unlinkat(importFD(dir), name, 0); err != nil {
			return errRefused
		}
		rows[index].Disposition = DispositionRemoved
	}
	return nil
}

func scanOnlineObjects(ctx context.Context, options OnlineReportOptions, limit int) ([]string, error) {
	dir, err := openImportDirectory(options.MirrorDirectory)
	if err != nil {
		return nil, errRefused
	}
	defer closeQuietly(dir)
	if !outsideOfflineAncestors(dir) {
		return nil, errRefused
	}
	entries, err := dir.ReadDir(limit + 1) // The extra entry may be the private staging directory.
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errRefused
	}
	if extra, err := dir.ReadDir(1); len(extra) > 0 || !errors.Is(err, io.EOF) {
		return nil, errRefused
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if name == bundleStagingName && entry.IsDir() {
			continue
		}
		digest, ok := mirrormaterialization.MirrorObjectDigest(name)
		if !ok || len(names) == limit || ctx.Err() != nil {
			return nil, errRefused
		}
		file, _, err := openImportRegular(dir, name)
		if err != nil {
			return nil, errRefused
		}
		err = hashCopy(ctx, io.Discard, file, digest, options.MaxArtefactBytes)
		closeQuietly(file)
		if err != nil {
			return nil, errRefused
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names, ctx.Err()
}

func fetchMirrorPins(ctx context.Context, options OnlineReportOptions, control string, limit int) (mirrormaterialization.MirrorPins, error) {
	maximum, err := retentionResponseBudget()
	if err != nil {
		return mirrormaterialization.MirrorPins{}, err
	}
	token, err := readCredential(options.CredentialFile)
	if err != nil {
		return mirrormaterialization.MirrorPins{}, err
	}
	client, closeClient, err := exportClient(options.CAFile, maximum)
	if err != nil {
		return mirrormaterialization.MirrorPins{}, err
	}
	defer closeClient()
	body, err := json.Marshal(map[string]string{"mirrorBaseUrl": options.MirrorBaseURL})
	if err != nil {
		return mirrormaterialization.MirrorPins{}, errRefused
	}
	status, header, raw, err := send(ctx, client, control+mirrormaterialization.MirrorPinsPath, token, body, maximum)
	if err != nil || status != http.StatusOK {
		return mirrormaterialization.MirrorPins{}, errRefused
	}
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	var pins mirrormaterialization.MirrorPins
	if err != nil || mediaType != "application/json" || !decodeRetentionJSON(raw, &pins) || pins.ObservedAt.IsZero() || pins.Objects == nil || len(pins.Objects) > limit {
		return mirrormaterialization.MirrorPins{}, errRefused
	}
	if !canonicalid.Valid(pins.InstanceID) {
		return mirrormaterialization.MirrorPins{}, errRefused
	}
	for name, reasons := range pins.Objects {
		if _, ok := mirrormaterialization.MirrorObjectDigest(name); !ok || !validPinReasons(reasons) {
			return mirrormaterialization.MirrorPins{}, errRefused
		}
	}
	return pins, nil
}

func retentionResponseBudget() (int64, error) {
	limits, err := adminapi.LimitsV1()
	return int64(limits.ResponseBytes), err // #nosec G115 -- limits authority validates below MaxInt64.
}

func decodeRetentionJSON(raw []byte, destination any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(destination) == nil && errors.Is(decoder.Decode(&struct{}{}), io.EOF)
}

func validOnlineReport(report OnlineReport, limit int) bool {
	if _, ok := mirrormaterialization.MirrorObjectDigest("sha256:" + report.Binding); !ok || report.Scope != onlineScope ||
		report.ObservedAt.IsZero() || report.Objects == nil || len(report.Objects) > limit {
		return false
	}
	previous := ""
	for _, row := range report.Objects {
		if _, ok := mirrormaterialization.MirrorObjectDigest(row.Name); !ok || row.Name <= previous || !validPinReasons(row.Reasons) {
			return false
		}
		switch row.Status {
		case statusPinned:
			if len(row.Reasons) == 0 {
				return false
			}
		case statusUnpinned, statusUntracked:
			if len(row.Reasons) != 0 {
				return false
			}
		default:
			return false
		}
		previous = row.Name
	}
	return true
}

func validPinReasons(reasons []string) bool {
	if reasons == nil {
		return false
	}
	last := ""
	for _, reason := range reasons {
		switch reason {
		case mirrormaterialization.PinAssignedSnapshot, mirrormaterialization.PinInFlightOperation,
			mirrormaterialization.PinMaterialisationJob, mirrormaterialization.PinRollbackWindow:
			if reason <= last {
				return false
			}
		default:
			return false
		}
		last = reason
	}
	return true
}
