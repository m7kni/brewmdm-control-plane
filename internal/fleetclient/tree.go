// Package fleetclient implements the bounded, explicit fleet configuration client.
package fleetclient

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

var (
	errTree             = errors.New("invalid or changing fleet tree")
	errExportExists     = errors.New("export destination already exists; choose a new --tree")
	errExportIncomplete = errors.New("export incomplete; partial tree retained, use a new --tree")
)

func codec() fleetconfig.Codec {
	return fleetconfig.Codec{Limits: fleetconfig.ServerLimits()}
}

// Validate checks exact file bytes with the production closed contract. It does
// not replace those bytes with the canonical bytes used for semantic digests.
func Validate(request fleetconfig.PlanRequest) (fleetconfig.ValidatedBundle, error) {
	raw, err := json.Marshal(request)
	if err != nil {
		return fleetconfig.ValidatedBundle{}, errTree
	}
	if _, err = fleetconfig.DecodePlanRequest(raw); err != nil {
		return fleetconfig.ValidatedBundle{}, errTree
	}
	input := fleetconfig.Input{Root: fleetconfig.File{Path: request.Root.Path}, Files: []fleetconfig.File{}}
	input.Root.Content, err = base64.StdEncoding.Strict().DecodeString(request.Root.ContentBase64)
	if err != nil {
		return fleetconfig.ValidatedBundle{}, errTree
	}
	for _, f := range request.Files {
		raw, e := base64.StdEncoding.Strict().DecodeString(f.ContentBase64)
		if e != nil {
			return fleetconfig.ValidatedBundle{}, errTree
		}
		input.Files = append(input.Files, fleetconfig.File{Path: f.Path, Content: raw})
	}
	return codec().DecodeAndCanonicalize(input)
}

// ReadTree refuses links and non-regular files, including unlisted resource
// files. OpenRoot confines concurrent path replacement to the selected tree;
// identity and metadata are rechecked after all bytes have been read.
func ReadTree(directory string) (fleetconfig.PlanRequest, fleetconfig.ValidatedBundle, error) {
	return readTree(directory, rootHooks{})
}
func readTree(directory string, hooks rootHooks) (fleetconfig.PlanRequest, fleetconfig.ValidatedBundle, error) {
	empty := fleetconfig.PlanRequest{}
	bounds, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return empty, fleetconfig.ValidatedBundle{}, err
	}
	acquired, err := acquireTree(directory, false, hooks)
	if err != nil {
		return empty, fleetconfig.ValidatedBundle{}, err
	}
	defer acquired.close()
	root := acquired.root
	identities := map[string]fs.FileInfo{}
	total := uint64(0)
	request := fleetconfig.PlanRequest{Files: []fleetconfig.TransportFile{}}
	read := func(name string, maximum uint64) (fleetconfig.TransportFile, error) {
		before, e := root.Lstat(name)
		if e != nil || !before.Mode().IsRegular() || before.Size() < 0 || uint64(before.Size()) > maximum { // #nosec G115 -- the short-circuit condition rejects negative file sizes.
			return fleetconfig.TransportFile{}, errTree
		}
		f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return fleetconfig.TransportFile{}, errTree
		}
		defer func() { _ = f.Close() }()
		raw, e := readStable(f, before, maximum)
		if e != nil || uint64(len(raw)) > bounds.BundleBytes-total {
			return fleetconfig.TransportFile{}, errTree
		}
		total += uint64(len(raw))
		identities[name] = before
		return fleetconfig.TransportFile{Path: name, ContentBase64: base64.StdEncoding.EncodeToString(raw)}, nil
	}
	request.Root, err = read("fleet.json", bounds.RootBytes)
	if err != nil {
		return empty, fleetconfig.ValidatedBundle{}, err
	}
	// Read bounded directory batches instead of WalkDir's unbounded sorted
	// directory snapshots. Unrelated .git and CI files are never enumerated.
	readDirectory := func(name string, maximum uint64) ([]os.DirEntry, error) {
		before, e := root.Lstat(name)
		if e != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
			return nil, errTree
		}
		f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, errTree
		}
		defer func() { _ = f.Close() }()
		opened, e := f.Stat()
		if e != nil || !same(before, opened) {
			return nil, errTree
		}
		entries, e := f.ReadDir(int(maximum) + 1) // #nosec G115 -- maximum is a count from the validated limits authority, below MaxInt64.
		if e != nil && !errors.Is(e, io.EOF) || uint64(len(entries)) > maximum {
			return nil, errTree
		}
		after, e := f.Stat()
		if e != nil || !same(before, after) {
			return nil, errTree
		}
		identities[name] = before
		return entries, nil
	}
	if _, e := root.Lstat("resources"); e == nil {
		directories, e := readDirectory("resources", bounds.ResourceFiles)
		if e != nil {
			return empty, fleetconfig.ValidatedBundle{}, e
		}
		allowed := map[string]bool{}
		for _, kind := range fleetconfig.ResourceKinds() {
			allowed[fleetconfig.ResourceDirectory(kind)] = true
		}
		for _, directory := range directories {
			name := "resources/" + directory.Name()
			if !allowed[name] {
				return empty, fleetconfig.ValidatedBundle{}, errTree
			}
			entries, e := readDirectory(name, bounds.ResourceFiles-uint64(len(request.Files)))
			if e != nil {
				return empty, fleetconfig.ValidatedBundle{}, e
			}
			for _, entry := range entries {
				file, e := read(name+"/"+entry.Name(), bounds.ResourceBytes)
				if e != nil {
					return empty, fleetconfig.ValidatedBundle{}, e
				}
				request.Files = append(request.Files, file)
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return empty, fleetconfig.ValidatedBundle{}, errTree
	}
	sort.Slice(request.Files, func(i, j int) bool { return request.Files[i].Path < request.Files[j].Path })

	bundle, err := Validate(request)
	if err != nil {
		return empty, fleetconfig.ValidatedBundle{}, err
	}
	for name, before := range identities {
		after, e := root.Lstat(name)
		if e != nil || !same(before, after) {
			return empty, fleetconfig.ValidatedBundle{}, errTree
		}
	}
	if err = acquired.verify(); err != nil {
		return empty, fleetconfig.ValidatedBundle{}, err
	}

	return request, bundle, nil
}

type stableFile interface {
	io.Reader
	Stat() (fs.FileInfo, error)
}

func readStable(f stableFile, before fs.FileInfo, maximum uint64) ([]byte, error) {
	opened, err := f.Stat()
	if err != nil || !same(before, opened) {
		return nil, errTree
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(maximum)+1)) // #nosec G115 -- maximum comes from the limits loader, validated below MaxInt64.
	if err != nil || uint64(len(raw)) > maximum {
		return nil, errTree
	}
	after, err := f.Stat()
	if err != nil || !same(before, after) || int64(len(raw)) != before.Size() {
		return nil, errTree
	}
	return raw, nil
}

func same(a, b fs.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && sameChangeTime(a, b)
}

// WriteExport creates a new directory only, and validates the complete export
// before writing. Existing trees are never overwritten or merged.
func WriteExport(directory string, response fleetconfig.ExportResponse) error {
	return writeExport(directory, response, rootHooks{})
}
func writeExport(directory string, response fleetconfig.ExportResponse, hooks rootHooks) error {
	request := fleetconfig.PlanRequest{Root: response.Root, Files: response.Files}
	bundle, err := Validate(request)
	if err != nil || response.APIVersion != fleetconfig.APIVersion || bundle.BundleDigest != response.BundleDigest {
		return errTree
	}
	acquired, err := acquireTree(directory, true, hooks)
	if err != nil {
		return err
	}
	defer acquired.close()
	if err := writeExportFiles(acquired.root, append([]fleetconfig.TransportFile{request.Root}, request.Files...)); err != nil {
		return errExportIncomplete
	}
	if err := acquired.verifyExport(); err != nil {
		return errExportIncomplete
	}
	return nil
}

func writeExportFiles(root *os.Root, files []fleetconfig.TransportFile) error {
	for _, file := range files {
		if strings.Contains(file.Path, "/") {
			if err := root.MkdirAll(filepath.Dir(file.Path), 0700); err != nil {
				return errExportIncomplete
			}
		}
		raw, e := base64.StdEncoding.Strict().DecodeString(file.ContentBase64)
		if e != nil {
			return errExportIncomplete
		}
		f, e := root.OpenFile(file.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return errExportIncomplete
		}
		_, writeErr := f.Write(raw)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			return errExportIncomplete
		}
	}
	return nil
}

type rootHooks struct{ beforeOpen, afterOpen func(string) }

func (h rootHooks) before(name string) {
	if h.beforeOpen != nil {
		h.beforeOpen(name)
	}
}
func (h rootHooks) after(name string) {
	if h.afterOpen != nil {
		h.afterOpen(name)
	}
}
