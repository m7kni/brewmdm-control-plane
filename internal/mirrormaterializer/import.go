//go:build linux || darwin

package mirrormaterializer

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/homebrewapi"
	"golang.org/x/sys/unix"
)

// The import half of docs/offline-mirror-bundle.md. Import verifies a whole
// bundle in private staging and publishes one immutable generation tree by one
// rename, or publishes nothing.
const (
	// importClientProfile is the one reviewed client behaviour profile: current
	// Homebrew, which fetches internal/packages.<bottleTag>.jws.json and then OCI
	// manifests and bottle blobs by digest.
	importClientProfile = "homebrew-5"
	packagesDocument    = "packages"

	generationAPIPrefix      = "api"
	generationArtifactPrefix = "artifacts"
)

// ImportClass is the contract's rejection class.
type ImportClass string

// The rejection classes of docs/offline-mirror-bundle.md.
const (
	ImportIncomplete        ImportClass = "incomplete"
	ImportAltered           ImportClass = "altered"
	ImportWrongPlatform     ImportClass = "wrong-platform"
	ImportUnsupportedClient ImportClass = "unsupported-client"
	ImportUnauthorised      ImportClass = "unauthorised"
)

// Roles a refusal names beside the object roles of the manifest.
const (
	roleBundle     = "bundle"
	roleManifest   = "manifest"
	roleRequest    = "request"
	roleGeneration = "generation"
)

// ImportRefusal names why a bundle was refused. It carries the class and the
// object role only: never a path on the media, a URL or file content.
type ImportRefusal struct {
	Class ImportClass
	Role  string
}

func (refusal *ImportRefusal) Error() string {
	return fmt.Sprintf("mirror import refused: %s (%s)", refusal.Class, refusal.Role)
}

func (refusal *ImportRefusal) Unwrap() error { return errRefused }

func refuse(class ImportClass, role string) error {
	return &ImportRefusal{Class: class, Role: role}
}

// ErrReadback reports a generation that was published whole but whose served
// copy did not verify. Nothing refers to the tree; running the same import
// again resumes from it.
var ErrReadback = errors.New("the published generation did not verify through the customer's HTTPS service")

// ImportOptions are local operator policy. RequestDigest is the digest of the
// export request, read from the destination control plane and never from the
// media: it is what authorises the bundle.
type ImportOptions struct {
	BundleDirectory, RequestDigest         string
	MirrorBaseURL, MirrorDirectory, CAFile string
	MaxArtefactBytes                       int64
	Timeout                                time.Duration
	// Offline skips HTTPS readback, not bundle verification. MirrorBaseURL
	// still determines the served path layout. CAFile is only for readback.
	Offline bool
	// apiKey replaces the pinned upstream API key in tests.
	apiKey *rsa.PublicKey
}

// checkedBundle is a bundle whose shape, manifest and request are verified. Its
// object bodies are not read yet.
type checkedBundle struct {
	request exportRequest
	objects []bundleObject
	// files maps each path of the generation tree to its object digest.
	files map[string]string
}

// Import verifies a bundle and publishes a complete generation. The dedicated
// mirror root must already
// contain a real generations directory and a private .brewmdm-import directory
// with a 0600 lock file. Keep the reservation and its directory ancestry fixed
// while writers run; mount aliases of this tree are unsupported. All importers
// must respect the lock, and the served tree has no retirement path. Use a
// read-only HTTPS service that denies hidden entries and directory listings. A
// failed readback retains the generation. Offline import publishes locally
// without readback. Neither mode releases the generation to endpoints.
func Import(ctx context.Context, options ImportOptions) (result error) {
	if ctx == nil || !filepath.IsAbs(options.BundleDirectory) || !filepath.IsAbs(options.MirrorDirectory) ||
		options.CAFile != "" && (options.Offline || !filepath.IsAbs(options.CAFile)) ||
		options.MaxArtefactBytes <= 0 || options.MaxArtefactBytes == math.MaxInt64 || options.Timeout <= 0 || len(options.RequestDigest) != len(requestDigest(nil)) {
		return errRefused
	}
	base, err := parseMirrorBase(options.MirrorBaseURL)
	if err != nil {
		return errRefused
	}
	key := options.apiKey
	if key == nil {
		if key, err = homebrewapi.PinnedKey(); err != nil {
			return errRefused
		}
	}
	var client *http.Client
	if !options.Offline {
		var closeIdle func()
		client, closeIdle, err = exportClient(options.CAFile, options.MaxArtefactBytes)
		if err != nil {
			return errRefused
		}
		defer closeIdle()
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	bundle, err := openImportDirectory(options.BundleDirectory)
	if err != nil {
		return refuse(ImportIncomplete, roleBundle)
	}
	defer closeQuietly(bundle)
	if err := checkEntries(bundle, []string{"manifest.json", "manifest.sha256", "objects", "request.json"}, roleBundle); err != nil {
		return err
	}
	objects, err := openBundleDirectory(bundle, "objects")
	if err != nil {
		return err
	}
	defer closeQuietly(objects)
	if err := checkEntries(objects, []string{"sha256"}, roleBundle); err != nil {
		return err
	}
	digests, err := openBundleDirectory(objects, "sha256")
	if err != nil {
		return err
	}
	defer closeQuietly(digests)
	checked, err := checkBundle(bundle, digests, options, base)
	if err != nil {
		return err
	}

	mirror, err := openImportDirectory(options.MirrorDirectory)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(mirror)
	if sameImportIdentity(mirror, bundle) || !ownedImportDirectory(mirror, mirror, false) || !importLocalFilesystem(mirror) {
		return errRefused
	}
	workspace, err := exactImportDirectoryAt(mirror, importWorkspace)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(workspace)
	if !ownedImportDirectory(workspace, mirror, true) {
		return errRefused
	}
	lock, err := lockImportWorkspace(workspace)
	if err != nil {
		return err
	}
	defer closeQuietly(lock)
	generations, err := exactImportDirectoryAt(mirror, GenerationsDirectory)
	if err != nil {
		return refuse(ImportAltered, roleGeneration)
	}
	defer closeQuietly(generations)
	if !ownedImportDirectory(generations, mirror, false) {
		return refuse(ImportAltered, roleGeneration)
	}
	stable := func() bool {
		current, err := openImportDirectory(options.MirrorDirectory)
		if err != nil {
			return false
		}
		defer closeQuietly(current)
		return sameImportIdentity(mirror, current) && sameImportDirectoryAt(mirror, importWorkspace, workspace) &&
			sameImportDirectoryAt(mirror, GenerationsDirectory, generations) && sameImportLock(workspace, lock)
	}
	highest, err := highestGeneration(ctx, generations)
	if err != nil {
		return err
	}
	if checked.request.Generation < highest {
		return refuse(ImportUnauthorised, roleGeneration)
	}

	stagingName := "import-" + uuid.NewString()
	staging, err := createPrivateImportDirectory(workspace, stagingName)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(staging)
	defer func() {
		if err := discardImportScratch(workspace, stagingName, staging); err != nil && result == nil {
			result = errRefused
		}
	}()
	staged, err := createPrivateImportDirectory(staging, "objects")
	if err != nil {
		return errRefused
	}
	defer closeQuietly(staged)
	lengths := make(map[string]int64, len(checked.objects))
	for _, object := range checked.objects {
		if err := stageObject(ctx, digests, staged, object, options.MaxArtefactBytes); err != nil {
			return err
		}
		lengths[object.SHA256] = object.ByteLength
	}
	if err := verifyClosure(staged, checked, key, options.MaxArtefactBytes); err != nil {
		return err
	}

	number := strconv.FormatInt(checked.request.Generation, 10)
	var generation *os.File
	if checked.request.Generation == highest {
		generation, err = importDirectoryAt(generations, number)
		if err != nil {
			return refuse(ImportAltered, roleGeneration)
		}
		defer closeQuietly(generation)
		if !ownedImportDirectory(generation, generations, false) || !sameGeneration(ctx, generation, checked.files, lengths, options.MaxArtefactBytes) {
			return refuse(ImportAltered, roleGeneration)
		}
	} else {
		generation, err = createServedImportDirectory(staging, "tree")
		if err != nil {
			return errRefused
		}
		defer closeQuietly(generation)
		for _, name := range sortedKeys(checked.files) {
			if err := linkImportObject(staged, generation, name, checked.files[name]); err != nil {
				return errRefused
			}
		}
		if ctx.Err() != nil || !stable() || !sameImportDirectoryAt(staging, "tree", generation) ||
			publishImportDirectory(staging, "tree", generations, number) != nil {
			return refuse(ImportAltered, roleGeneration)
		}
	}
	if !stable() || !sameImportDirectoryAt(generations, number, generation) {
		if options.Offline {
			return refuse(ImportAltered, roleGeneration)
		}
		return ErrReadback
	}
	if options.Offline {
		return nil
	}
	target := GenerationsDirectory + "/" + number
	for _, name := range sortedKeys(checked.files) {
		if err := verifyServed(ctx, client, base.String()+target+"/"+name, checked.files[name], options.MaxArtefactBytes); err != nil {
			return ErrReadback
		}
	}
	if !stable() || !sameImportDirectoryAt(generations, number, generation) {
		return ErrReadback
	}
	return nil
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// checkBundle runs the contract's steps 2 to 4: the bundle's shape, its
// manifest, then its request against the authorised digest.
func checkBundle(bundle, digests *os.File, options ImportOptions, base *url.URL) (checkedBundle, error) {
	manifestBytes, err := readBundleFile(bundle, "manifest.json", roleManifest, options.MaxArtefactBytes)
	if err != nil {
		return checkedBundle{}, err
	}
	sidecar, err := readBundleFile(bundle, "manifest.sha256", roleManifest, options.MaxArtefactBytes)
	if err != nil {
		return checkedBundle{}, err
	}
	sum := sha256.Sum256(manifestBytes)
	if string(sidecar) != hex.EncodeToString(sum[:])+"\n" {
		return checkedBundle{}, refuse(ImportAltered, roleManifest)
	}
	if err := checkHeader(manifestBytes, exportManifestSchemaID, roleManifest); err != nil {
		return checkedBundle{}, err
	}
	var manifest bundleManifest
	if json.Unmarshal(manifestBytes, &manifest) != nil {
		return checkedBundle{}, refuse(ImportAltered, roleManifest)
	}
	requestBytes, err := readBundleFile(bundle, "request.json", roleRequest, options.MaxArtefactBytes)
	if err != nil {
		return checkedBundle{}, err
	}
	if requestDigest(requestBytes) != options.RequestDigest {
		return checkedBundle{}, refuse(ImportUnauthorised, roleRequest)
	}
	if err := checkHeader(requestBytes, exportRequestSchemaID, roleRequest); err != nil {
		return checkedBundle{}, err
	}
	request, planned, err := checkRequest(requestBytes, base)
	if err != nil {
		return checkedBundle{}, err
	}
	listed := map[string]bool{}
	for _, object := range manifest.Objects {
		listed[object.SHA256] = true
	}
	for _, object := range planned {
		if !listed[object.sha256] {
			return checkedBundle{}, refuse(ImportIncomplete, object.role)
		}
	}
	if VerifyBundleManifest(requestBytes, manifestBytes) != nil {
		return checkedBundle{}, refuse(ImportAltered, roleManifest)
	}
	names := make([]string, 0, len(manifest.Objects))
	for _, object := range manifest.Objects {
		names = append(names, object.SHA256)
	}
	if err := checkEntries(digests, names, roleBundle); err != nil {
		return checkedBundle{}, err
	}
	files, err := generationFiles(request, base)
	if err != nil {
		return checkedBundle{}, err
	}
	return checkedBundle{request: request, objects: manifest.Objects, files: files}, nil
}

// checkEntries requires the directory to hold exactly the named entries, given in
// ascending order. It reads no more names than it needs to see one too many.
func checkEntries(directory *os.File, names []string, role string) error {
	opened, err := importNamesReader(directory)
	if err != nil {
		return refuse(ImportIncomplete, role)
	}
	defer closeQuietly(opened)
	entries, err := opened.Readdirnames(len(names) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return refuse(ImportIncomplete, role)
	}
	// Readdirnames may return fewer names than asked for before the end.
	for len(entries) <= len(names) {
		more, err := opened.Readdirnames(len(names) + 1 - len(entries))
		if len(more) == 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				return refuse(ImportIncomplete, role)
			}
			break
		}
		entries = append(entries, more...)
	}
	for _, entry := range entries {
		if _, found := slices.BinarySearch(names, entry); !found {
			return refuse(ImportAltered, role)
		}
	}
	if len(entries) != len(names) {
		return refuse(ImportIncomplete, role)
	}
	return nil
}

func openBundleDirectory(parent *os.File, name string) (*os.File, error) {
	dir, err := importDirectoryAt(parent, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, refuse(ImportIncomplete, roleBundle)
	}
	if err != nil {
		return nil, refuse(ImportAltered, roleBundle)
	}
	return dir, nil
}

// openBundleFile opens one regular file with one link: no symbolic link, no
// special file and no hard link to a file outside the bundle.
func openBundleFile(bundle *os.File, name, role string, maximum int64) (*os.File, int64, error) {
	opened, stat, err := openImportRegular(bundle, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, refuse(ImportIncomplete, role)
	}
	if err != nil {
		return nil, 0, refuse(ImportAltered, role)
	}
	if stat.Nlink != 1 {
		closeQuietly(opened)
		return nil, 0, refuse(ImportAltered, role)
	}
	if stat.Size > maximum {
		closeQuietly(opened)
		return nil, 0, errRefused
	}
	return opened, stat.Size, nil
}

func readBundleFile(bundle *os.File, name, role string, maximum int64) ([]byte, error) {
	opened, _, err := openBundleFile(bundle, name, role, maximum)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(opened)
	data, err := io.ReadAll(io.LimitReader(opened, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return nil, errRefused
	}
	return data, nil
}

// checkHeader refuses an unknown schema, version or client profile before the
// strict decode, so that a newer format is named as unsupported, not altered.
func checkHeader(raw []byte, schema, role string) error {
	var header struct {
		ClientProfile   string `json:"clientProfile"`
		ProtocolVersion int    `json:"protocolVersion"`
		SchemaID        string `json:"schemaId"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return refuse(ImportAltered, role)
	}
	if header.SchemaID != schema || header.ProtocolVersion != exportProtocolVersion || header.ClientProfile != importClientProfile {
		return refuse(ImportUnsupportedClient, role)
	}
	return nil
}

// supportedCell reports the one evidenced endpoint cell: macOS on arm64.
func supportedCell(cell exportCell) bool {
	name, ok := strings.CutPrefix(cell.BottleTag, "arm64_")
	return ok && name != "" && name != "linux" && cell.Platform == "macos" && cell.Architecture == "arm64"
}

// checkRequest decodes the authorised request and checks what this importer and
// its client profile support.
func checkRequest(raw []byte, base *url.URL) (exportRequest, []plannedObject, error) {
	var loose exportRequest
	if json.Unmarshal(raw, &loose) != nil {
		return exportRequest{}, nil, refuse(ImportAltered, roleRequest)
	}
	tags := map[string]bool{}
	for _, cell := range loose.Cells {
		if !supportedCell(cell) {
			return exportRequest{}, nil, refuse(ImportWrongPlatform, roleRequest)
		}
		tags[cell.BottleTag] = true
	}
	for _, formula := range loose.Formulae {
		for _, bottle := range formula.Bottles {
			if !tags[bottle.BottleTag] {
				return exportRequest{}, nil, refuse(ImportWrongPlatform, roleRequest)
			}
		}
	}
	request, err := decodeExportRequest(raw)
	if err != nil {
		return exportRequest{}, nil, refuse(ImportAltered, roleRequest)
	}
	planned, err := planObjects(request)
	if err != nil {
		return exportRequest{}, nil, refuse(ImportAltered, roleRequest)
	}
	// The profile fetches one signed packages document per cell and nothing else
	// by a fixed name.
	if len(request.APIDocuments) != len(request.Cells) {
		return exportRequest{}, nil, refuse(ImportUnsupportedClient, RoleAPIDocument)
	}
	for _, cell := range request.Cells {
		if _, ok := apiDocumentFor(request, cell); !ok {
			return exportRequest{}, nil, refuse(ImportUnsupportedClient, RoleAPIDocument)
		}
	}
	// The generation's artifact domain appends its generation path to base.
	// If that domain starts with /v2, the client does not repeat the segment.
	omitV2 := strings.HasPrefix(base.Path, "/v2/")
	for _, formula := range request.Formulae {
		if len(formula.Bottles) != len(request.Cells) {
			return exportRequest{}, nil, refuse(ImportIncomplete, RoleBottleBlob)
		}
		image, ok := coreOCIImage(formula.Name)
		if !ok {
			return exportRequest{}, nil, refuse(ImportUnsupportedClient, RoleOCIManifest)
		}
		for _, bottle := range formula.Bottles {
			if !matchesOCIPath(bottle.Manifest, image, "manifests", omitV2) {
				return exportRequest{}, nil, refuse(ImportUnsupportedClient, RoleOCIManifest)
			}
			if !matchesOCIPath(bottle.Blob, image, "blobs", omitV2) {
				return exportRequest{}, nil, refuse(ImportUnsupportedClient, RoleBottleBlob)
			}
		}
	}
	return request, planned, nil
}

var ociNameComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

// coreOCIImage mirrors the client's image name mapping for an unqualified core
// formula. A tap-qualified name is not in this static profile.
func coreOCIImage(formula string) (string, bool) {
	if strings.Contains(formula, "/") {
		return "", false
	}
	image := strings.ReplaceAll(strings.ReplaceAll(formula, "@", "/"), "+", "x")
	for _, segment := range strings.Split(image, "/") {
		if !ociNameComponent.MatchString(segment) {
			return "", false
		}
	}
	return "homebrew/core/" + image, true
}

func matchesOCIPath(object exportObject, image, collection string, omitV2 bool) bool {
	suffix := image + "/" + collection + "/sha256:" + object.SHA256
	upstream := "v2/" + suffix
	served := upstream
	if omitV2 {
		served = suffix
	}
	return object.UpstreamPath == "/"+upstream && object.RequestPath == served
}

func apiDocumentFor(request exportRequest, cell exportCell) (exportAPIDocument, bool) {
	for _, document := range request.APIDocuments {
		if document.Role == packagesDocument && document.RequestPath == "internal/packages."+cell.BottleTag+".jws.json" {
			return document, true
		}
	}
	return exportAPIDocument{}, false
}

// generationFiles lays the generation tree out at the request paths. One path
// names one object, and every path must be a plain URL below the mirror base.
func generationFiles(request exportRequest, base *url.URL) (map[string]string, error) {
	files := map[string]string{}
	add := func(prefix, requestPath, digest, role string) error {
		name := prefix + "/" + requestPath
		if existing, ok := files[name]; ok && existing != digest {
			return refuse(ImportAltered, role)
		}
		if _, err := parseURL(base.String() + GenerationsDirectory + "/0/" + name); err != nil {
			return refuse(ImportAltered, role)
		}
		files[name] = digest
		return nil
	}
	for _, document := range request.APIDocuments {
		if err := add(generationAPIPrefix, document.RequestPath, document.SHA256, RoleAPIDocument); err != nil {
			return nil, err
		}
	}
	for _, formula := range request.Formulae {
		for _, bottle := range formula.Bottles {
			if err := add(generationArtifactPrefix, bottle.Manifest.RequestPath, bottle.Manifest.SHA256, RoleOCIManifest); err != nil {
				return nil, err
			}
			if err := add(generationArtifactPrefix, bottle.Blob.RequestPath, bottle.Blob.SHA256, RoleBottleBlob); err != nil {
				return nil, err
			}
		}
	}
	for name := range files {
		// A path that is also another path's directory cannot be served.
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if _, ok := files[parent]; ok {
				return nil, refuse(ImportAltered, roleRequest)
			}
		}
	}
	return files, nil
}

// generationNumber reads a directory name that is a canonical generation number.
func generationNumber(name string) (int64, bool) {
	number, err := strconv.ParseInt(name, 10, 64)
	return number, err == nil && number > 0 && strconv.FormatInt(number, 10) == name
}

// The replay floor includes every generation. A non-canonical or non-directory
// member makes the floor uncertain, so refuse rather than skipping it.
func highestGeneration(ctx context.Context, generations *os.File) (int64, error) {
	reader, err := importNamesReader(generations)
	if err != nil {
		return 0, errRefused
	}
	defer closeQuietly(reader)
	var highest int64
	for {
		if ctx.Err() != nil {
			return 0, errRefused
		}
		names, err := reader.Readdirnames(1)
		if errors.Is(err, io.EOF) {
			return highest, nil
		}
		if err != nil {
			return 0, errRefused
		}
		name := names[0]
		number, ok := generationNumber(name)
		if !ok {
			return 0, refuse(ImportAltered, roleGeneration)
		}
		dir, err := importDirectoryAt(generations, name)
		if err != nil {
			return 0, refuse(ImportAltered, roleGeneration)
		}
		owned := ownedImportDirectory(dir, generations, false)
		closeQuietly(dir)
		if !owned {
			return 0, refuse(ImportAltered, roleGeneration)
		}
		highest = max(highest, number)
	}
}

// stageObject copies one object off the media, hashing and counting as it
// streams and stopping one byte past its declared length. Later steps read only
// this copy.
func stageObject(ctx context.Context, bundle, staged *os.File, object bundleObject, maximum int64) error {
	if object.ByteLength > maximum {
		return errRefused
	}
	source, size, err := openBundleFile(bundle, object.SHA256, object.Role, maximum)
	if err != nil {
		return err
	}
	defer closeQuietly(source)
	if size != object.ByteLength {
		return refuse(ImportAltered, object.Role)
	}
	target, err := importOpenAt(staged, object.SHA256, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o600)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(target)
	hash := sha256.New()
	copied, err := io.Copy(io.MultiWriter(target, hash), io.LimitReader(contextReader{ctx, source}, object.ByteLength+1))
	if err != nil {
		return errRefused
	}
	if copied != object.ByteLength || hex.EncodeToString(hash.Sum(nil)) != object.SHA256 {
		return refuse(ImportAltered, object.Role)
	}
	if target.Sync() != nil || target.Chmod(0o444) != nil || target.Close() != nil {
		return errRefused
	}
	return nil
}

// Exact retry needs the complete directory and file inventory, not just a
// match on the objects that happen to be served. Each level is opened from its
// held parent. No link, extra child or out-of-budget read counts as a match.
// A nil lengths map is for request-only verification: a request binds the
// path and digest but has no manifest byte counts.
func sameGeneration(ctx context.Context, generation *os.File, files map[string]string, lengths map[string]int64, maximum int64) bool {
	type inventory struct {
		files map[string]string
		dirs  map[string]bool
	}
	byDirectory := map[string]*inventory{}
	at := func(dir string) *inventory {
		if byDirectory[dir] == nil {
			byDirectory[dir] = &inventory{files: map[string]string{}, dirs: map[string]bool{}}
		}
		return byDirectory[dir]
	}
	for name, digest := range files {
		dir := path.Dir(name)
		at(dir).files[path.Base(name)] = digest
		for dir != "." {
			parent := path.Dir(dir)
			at(parent).dirs[path.Base(dir)] = true
			dir = parent
		}
	}
	var match func(*os.File, string) bool
	match = func(dir *os.File, relative string) bool {
		if !servedImportDirectory(dir, generation) || ctx.Err() != nil {
			return false
		}
		expected := at(relative)
		reader, err := importNamesReader(dir)
		if err != nil {
			return false
		}
		defer closeQuietly(reader)
		seen := 0
		for {
			names, err := reader.Readdirnames(1)
			if errors.Is(err, io.EOF) {
				return seen == len(expected.dirs)+len(expected.files) && ctx.Err() == nil
			}
			if err != nil || ctx.Err() != nil {
				return false
			}
			name := names[0]
			if expected.dirs[name] {
				child, err := importDirectoryAt(dir, name)
				if err != nil {
					return false
				}
				ok := match(child, path.Join(relative, name))
				closeQuietly(child)
				if !ok {
					return false
				}
			} else {
				digest, ok := expected.files[name]
				if !ok {
					return false
				}
				length := int64(-1)
				if lengths != nil {
					var present bool
					length, present = lengths[digest]
					if !present || length < 0 {
						return false
					}
				}
				if !matchesImportObject(ctx, dir, name, digest, length, maximum) {
					return false
				}
			}
			seen++
		}
	}
	return match(generation, ".")
}

func matchesImportObject(ctx context.Context, dir *os.File, name, digest string, length, maximum int64) bool {
	opened, stat, err := openImportRegular(dir, name)
	if err != nil {
		return false
	}
	defer closeQuietly(opened)
	parent, err := importStat(dir)
	if err != nil || stat.Dev != parent.Dev || stat.Mode&0o777 != 0o444 || int64(stat.Uid) != int64(os.Geteuid()) ||
		stat.Size < 0 || stat.Size > maximum || (length >= 0 && stat.Size != length) {
		return false
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(contextReader{ctx, opened}, stat.Size+1))
	return err == nil && size == stat.Size && hex.EncodeToString(hash.Sum(nil)) == digest
}

// verifyClosure is the contract's step 6 over the staged copies: each signed API
// document's signature, then what it declares against the request, then each OCI
// manifest's one layer against its bottle blob.
func verifyClosure(staged *os.File, checked checkedBundle, key *rsa.PublicKey, maximum int64) error {
	read := func(digest string) ([]byte, error) {
		opened, _, err := openImportRegular(staged, digest)
		if err != nil {
			return nil, errRefused
		}
		defer closeQuietly(opened)
		data, err := io.ReadAll(io.LimitReader(opened, maximum+1))
		if err != nil || int64(len(data)) > maximum {
			return nil, errRefused
		}
		return data, nil
	}
	lengths := map[string]int64{}
	for _, object := range checked.objects {
		lengths[object.SHA256] = object.ByteLength
	}
	allowed := map[string]map[string]bool{}
	for _, cell := range checked.request.Cells {
		document, ok := apiDocumentFor(checked.request, cell)
		if !ok {
			return refuse(ImportUnsupportedClient, RoleAPIDocument)
		}
		raw, err := read(document.SHA256)
		if err != nil {
			return err
		}
		payload, err := homebrewapi.VerifyDocument(raw, key)
		if err != nil {
			return refuse(ImportAltered, RoleAPIDocument)
		}
		var packages struct {
			Formulae map[string]json.RawMessage `json:"formulae"`
		}
		if json.Unmarshal(payload, &packages) != nil {
			return refuse(ImportAltered, RoleAPIDocument)
		}
		for _, formula := range checked.request.Formulae {
			entry, ok := packages.Formulae[formula.Name]
			if !ok {
				return refuse(ImportAltered, RoleAPIDocument)
			}
			dependencies, err := checkDeclaredFormula(entry, formula, cell)
			if err != nil {
				return err
			}
			if allowed[formula.Name] == nil {
				allowed[formula.Name] = map[string]bool{}
			}
			for name := range dependencies {
				allowed[formula.Name][name] = true
			}
		}
	}
	for _, formula := range checked.request.Formulae {
		for _, name := range formula.RuntimeDependencies {
			if !allowed[formula.Name][name] {
				return refuse(ImportAltered, roleRequest)
			}
		}
		for _, bottle := range formula.Bottles {
			raw, err := read(bottle.Manifest.SHA256)
			if err != nil {
				return err
			}
			if err := checkBottleManifest(raw, bottle.Blob.SHA256, lengths[bottle.Blob.SHA256]); err != nil {
				return err
			}
		}
	}
	return checkReachable(checked.request)
}

// checkReachable requires the request to be exactly the closure of its roots.
func checkReachable(request exportRequest) error {
	dependencies := map[string][]string{}
	for _, formula := range request.Formulae {
		dependencies[formula.Name] = formula.RuntimeDependencies
	}
	reached := map[string]bool{}
	pending := slices.Clone(request.RootFormulae)
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if reached[name] {
			continue
		}
		reached[name] = true
		pending = append(pending, dependencies[name]...)
	}
	if len(reached) != len(request.Formulae) {
		return refuse(ImportAltered, roleRequest)
	}
	return nil
}

// checkBottleManifest requires an OCI image manifest whose single layer is the
// bottle blob. An index would be resolved by tag, so it is not supported.
func checkBottleManifest(raw []byte, blob string, length int64) error {
	var manifest struct {
		Layers []struct {
			Digest string   `json:"digest"`
			Size   int64    `json:"size"`
			URLs   []string `json:"urls"`
		} `json:"layers"`
		Manifests json.RawMessage `json:"manifests"`
	}
	if json.Unmarshal(bytes.TrimSpace(raw), &manifest) != nil {
		return refuse(ImportAltered, RoleOCIManifest)
	}
	if manifest.Manifests != nil {
		return refuse(ImportUnsupportedClient, RoleOCIManifest)
	}
	if len(manifest.Layers) != 1 || manifest.Layers[0].Digest != "sha256:"+blob || manifest.Layers[0].Size != length || len(manifest.Layers[0].URLs) != 0 {
		return refuse(ImportAltered, RoleOCIManifest)
	}
	return nil
}
