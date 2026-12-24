// Command tppcatalogue maintains the pinned Third-Party-Patcher catalogue in
// internal/mdm/thirdpartypatcher/catalogue. It reads a local checkout of the
// upstream repository at an exact revision and, for a release, the released
// package, and writes release.json plus the two profile examples. It never
// touches the network; fetch both inputs first and check the package digest
// against the one the upstream release publishes.
//
//	go run ./tools/tppcatalogue -source <checkout> -ref 1.5.5 -tag 1.5.5 -package <pkg> -released
//	go run ./tools/tppcatalogue -source <checkout> -ref main -tag main-<short revision>
//	go run ./tools/tppcatalogue -diff 1.5.0,1.5.5
package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/micromdm/plist"
)

const (
	manifestPath = "ProfileManifest/com.gilburns.patcher.plist"
	examplePath  = "MDM Examples/com.gilburns.patcher.plist"
	sourcePath   = "Shared/Preferences.swift"
)

var pinnedFiles = []string{
	"LICENSE", manifestPath, examplePath, "MDM Examples/com.gilburns.patcher.xml",
	thirdpartypatcher.NotifierExamplePath, thirdpartypatcher.AccessExamplePath, sourcePath,
}

// The released programs that read the preference domain.
var programs = map[string]string{
	"usr/local/bin/tpp/patcher":                                             "patcher",
	"usr/local/bin/tpp/patcherscheduler":                                    "patcherscheduler",
	"usr/local/bin/tpp/patcherreport":                                       "patcherreport",
	"usr/local/bin/tpp/PatcherMenu.app/Contents/MacOS/PatcherMenu":          "PatcherMenu",
	"usr/local/bin/tpp/PatcherNotifier.app/Contents/MacOS/PatcherNotifier":  "PatcherNotifier",
	"Applications/Available Software.app/Contents/MacOS/Available Software": "Available Software",
}

func main() {
	source := flag.String("source", "", "local upstream checkout")
	ref := flag.String("ref", "", "upstream revision to read")
	tag := flag.String("tag", "", "catalogue directory and release tag")
	packagePath := flag.String("package", "", "released package")
	released := flag.Bool("released", false, "the revision is a published release")
	root := flag.String("catalogue", "internal/mdm/thirdpartypatcher/catalogue", "catalogue directory")
	diff := flag.String("diff", "", "write the diff of two catalogue directories, as from,to")
	flag.Parse()
	var err error
	if *diff != "" {
		err = writeDiff(*root, *diff)
	} else {
		err = writeRelease(*source, *ref, *tag, *packagePath, *root, *released)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tppcatalogue:", err)
		os.Exit(1)
	}
}

func writeDiff(root, pair string) error {
	from, to, found := strings.Cut(pair, ",")
	if !found {
		return errors.New("-diff wants from,to")
	}
	releases := make([]*thirdpartypatcher.Release, 0, 2)
	for _, name := range []string{from, to} {
		raw, err := os.ReadFile(filepath.Join(root, filepath.Base(name), "release.json")) // #nosec G304 -- maintenance tool over its own catalogue.
		if err != nil {
			return err
		}
		release, err := thirdpartypatcher.DecodeRelease(raw)
		if err != nil {
			return err
		}
		releases = append(releases, release)
	}
	return writeJSON(filepath.Join(root, "diff-"+from+"-to-"+to+".json"), thirdpartypatcher.CompareReleases(releases[0], releases[1]))
}

func writeRelease(source, ref, tag, packagePath, root string, released bool) error {
	if source == "" || ref == "" || tag == "" || filepath.Base(tag) != tag {
		return errors.New("-source, -ref and -tag are required")
	}
	revision, err := git(source, "rev-parse", ref+"^{commit}")
	if err != nil {
		return err
	}
	release := thirdpartypatcher.Release{FormatVersion: 1, Tag: tag, Revision: strings.TrimSpace(string(revision)), Released: released, Files: []thirdpartypatcher.File{}, Binaries: []thirdpartypatcher.Binary{}}
	contents := map[string][]byte{}
	for _, path := range pinnedFiles {
		raw, err := git(source, "show", release.Revision+":"+path)
		if err != nil {
			return err
		}
		contents[path] = raw
		release.Files = append(release.Files, pin(path, raw))
	}
	binaries := map[string][]byte{}
	if packagePath != "" {
		raw, err := os.ReadFile(packagePath) // #nosec G304 -- maintenance tool over an operator-named package.
		if err != nil {
			return err
		}
		info, files, err := expand(raw)
		if err != nil {
			return err
		}
		release.Package = &thirdpartypatcher.Package{Name: filepath.Base(packagePath), Bytes: int64(len(raw)), SHA256: digest(raw), Identifier: info.Identifier, Version: info.Version}
		for path, name := range programs {
			program, found := files[path]
			if !found {
				return fmt.Errorf("package has no %s", path)
			}
			binaries[name] = program
			identifier, team, err := signature(program)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			release.Binaries = append(release.Binaries, thirdpartypatcher.Binary{File: pin(path, program), Identifier: identifier, Team: team})
		}
		sort.Slice(release.Binaries, func(i, j int) bool { return release.Binaries[i].Path < release.Binaries[j].Path })
	}
	if release.Keys, err = keys(contents, binaries); err != nil {
		return err
	}
	directory := filepath.Join(root, tag)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return err
	}
	// Every directory carries the notice; a release also carries its examples.
	copies := map[string]string{"LICENSE": "LICENSE"}
	if packagePath != "" {
		copies["patcher-notifier.mobileconfig"] = thirdpartypatcher.NotifierExamplePath
		copies["available-software-pppc.mobileconfig"] = thirdpartypatcher.AccessExamplePath
	}
	for name, path := range copies {
		if err := os.WriteFile(filepath.Join(directory, name), contents[path], 0o600); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(directory, "release.json"), release)
}

func git(source string, arguments ...string) ([]byte, error) {
	// #nosec G204 -- maintenance tool: the arguments are the fixed forms above over an operator-named checkout.
	out, err := exec.Command("git", append([]string{"-C", source}, arguments...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", arguments[0], err)
	}
	return out, nil
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func pin(path string, raw []byte) thirdpartypatcher.File {
	return thirdpartypatcher.File{Path: path, Bytes: int64(len(raw)), SHA256: digest(raw)}
}

func writeJSON(path string, value any) error {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return err
	}
	return os.WriteFile(path, out.Bytes(), 0o600)
}

type manifestKey struct {
	Name       string              `plist:"pfm_name"`
	Type       string              `plist:"pfm_type"`
	Default    any                 `plist:"pfm_default"`
	RangeList  []any               `plist:"pfm_range_list"`
	AppMinimum string              `plist:"pfm_app_min"`
	Segments   map[string][]string `plist:"pfm_segments"`
}

var (
	typedRead  = regexp.MustCompile(`prefs\["([A-Za-z]+)"\] as\? (Bool|Int) \?\? ([A-Za-z0-9]+)`)
	stringRead = regexp.MustCompile(`pref\("([A-Za-z]+)", default: ("[^"]*"|[A-Za-z.]+)\)`)
	plainRead  = regexp.MustCompile(`prefs\["([A-Za-z]+)"\] as\? String( \?\? ("[^"]*"))?`)
)

func keys(contents, binaries map[string][]byte) ([]thirdpartypatcher.Key, error) {
	found := map[string]*thirdpartypatcher.Key{}
	key := func(name string) *thirdpartypatcher.Key {
		if found[name] == nil {
			found[name] = &thirdpartypatcher.Key{Name: name}
		}
		return found[name]
	}
	var manifest struct {
		Keys []manifestKey `plist:"pfm_subkeys"`
	}
	if err := plist.Unmarshal(contents[manifestPath], &manifest); err != nil {
		return nil, err
	}
	for _, entry := range manifest.Keys {
		current := key(entry.Name)
		current.Type, current.ManifestType, current.AppMinimum = entry.Type, entry.Type, entry.AppMinimum
		if entry.Default != nil {
			raw, err := json.Marshal(entry.Default)
			if err != nil {
				return nil, err
			}
			current.ManifestDefault = raw
			if strings.Contains(string(raw), "@") {
				current.ManifestDefault, _ = json.Marshal(sample(string(raw)))
			}
		}
		for _, choice := range entry.RangeList {
			current.Choices = append(current.Choices, fmt.Sprint(choice))
		}
		for _, names := range entry.Segments {
			for _, name := range names {
				key(name).Layout = true
			}
		}
	}
	source := string(contents[sourcePath])
	for _, match := range typedRead.FindAllStringSubmatch(source, -1) {
		current := key(match[1])
		current.Type, current.SourceDefault = map[string]string{"Bool": "boolean", "Int": "integer"}[match[2]], match[3]
	}
	for _, match := range stringRead.FindAllStringSubmatch(source, -1) {
		current := key(match[1])
		current.Type, current.SourceDefault = "string", match[2]
	}
	for _, match := range plainRead.FindAllStringSubmatch(source, -1) {
		current := key(match[1])
		current.Type, current.SourceDefault = "string", "none"
		if match[3] != "" {
			current.SourceDefault = match[3]
		}
	}
	var example map[string]any
	if err := plist.Unmarshal(contents[examplePath], &example); err != nil {
		return nil, err
	}
	for name, value := range example {
		current := key(name)
		switch value.(type) {
		case bool:
			current.ExampleType = "boolean"
		case uint64, int64:
			current.ExampleType = "integer"
		case string:
			current.ExampleType = "string"
		default:
			return nil, fmt.Errorf("example %s has an unexpected type", name)
		}
		if current.Type == "" {
			current.Type = current.ExampleType
		}
	}
	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]thirdpartypatcher.Key, 0, len(names))
	for _, name := range names {
		current := found[name]
		if current.Type == "" {
			current.Type = "undefined"
		}
		for program, raw := range binaries {
			if carries(raw, name) {
				current.ReadBy = append(current.ReadBy, program)
			}
		}
		sort.Strings(current.ReadBy)
		if strings.Contains(current.SourceDefault, "@") {
			current.SourceDefault = sample(current.SourceDefault)
		}
		out = append(out, *current)
	}
	return out, nil
}

// sample stands for an upstream sample address: its digest still shows a change,
// and the address itself is never written into this repository.
func sample(value string) string { return "sample sha256:" + digest([]byte(value)) }

// carries reports whether a universal Swift binary holds the string. Swift keeps
// a string of up to 15 bytes in two immediates rather than in the string table,
// so a short name is looked for as the x86_64 slice's pair of 64-bit immediates,
// the second carrying the small-string length marker.
func carries(raw []byte, name string) bool {
	if len(name) > 15 {
		return bytes.Contains(raw, []byte("\x00"+name+"\x00"))
	}
	padded := make([]byte, 16)
	copy(padded, name)
	padded[15] = 0xe0 | byte(len(name)) // #nosec G115 -- at most 15.
	return bytes.Contains(raw, padded[:8]) && bytes.Contains(raw, padded[8:])
}

// signature reads the identifier and team of the first embedded code directory
// that carries a team: magic 0xfade0c02, then the identifier offset at byte 20
// and the team offset at byte 48 (code directory version 0x20200 and later). It
// reports what the program is signed as; it verifies no signature.
func signature(raw []byte) (identifier, team string, err error) {
	text := func(base, offset int) string {
		if offset <= 0 || base+offset >= len(raw) {
			return ""
		}
		value, _, _ := bytes.Cut(raw[base+offset:min(len(raw), base+offset+256)], []byte{0})
		return string(value)
	}
	magic := []byte{0xfa, 0xde, 0x0c, 0x02}
	for base := bytes.Index(raw, magic); base >= 0 && base+52 <= len(raw); {
		if binary.BigEndian.Uint32(raw[base+8:]) >= 0x20200 {
			identifier = text(base, int(binary.BigEndian.Uint32(raw[base+20:])))
			team = text(base, int(binary.BigEndian.Uint32(raw[base+48:])))
			if identifier != "" && len(team) == 10 {
				return identifier, team, nil
			}
		}
		next := bytes.Index(raw[base+4:], magic)
		if next < 0 {
			break
		}
		base += 4 + next
	}
	return "", "", errors.New("no team-signed code directory")
}

type packageInfo struct {
	Identifier string `xml:"identifier,attr"`
	Version    string `xml:"version,attr"`
}

type archiveFile struct {
	Name string `xml:"name"`
	Data *struct {
		Offset   int64 `xml:"offset"`
		Length   int64 `xml:"length"`
		Encoding struct {
			Style string `xml:"style,attr"`
		} `xml:"encoding"`
	} `xml:"data"`
}

// expand reads a flat component package: the xar table of contents, PackageInfo
// and the gzip cpio payload. It is a maintenance reader over a package whose
// digest is checked; it decides nothing about trust.
func expand(raw []byte) (packageInfo, map[string][]byte, error) {
	var info packageInfo
	if len(raw) < 28 || string(raw[:4]) != "xar!" {
		return info, nil, errors.New("not a flat package")
	}
	header := int64(binary.BigEndian.Uint16(raw[4:6]))
	compressed := int64(binary.BigEndian.Uint64(raw[8:16])) // #nosec G115 -- bounded by the length check below.
	if compressed < 0 || header+compressed > int64(len(raw)) {
		return info, nil, errors.New("malformed table of contents")
	}
	inflated, err := zlib.NewReader(bytes.NewReader(raw[header : header+compressed]))
	if err != nil {
		return info, nil, err
	}
	var contents struct {
		Files []archiveFile `xml:"toc>file"`
	}
	if err := xml.NewDecoder(inflated).Decode(&contents); err != nil {
		return info, nil, err
	}
	heap := header + compressed
	read := func(name string) ([]byte, error) {
		for _, file := range contents.Files {
			if file.Name != name || file.Data == nil {
				continue
			}
			start, end := heap+file.Data.Offset, heap+file.Data.Offset+file.Data.Length
			if file.Data.Offset < 0 || file.Data.Length < 0 || end > int64(len(raw)) {
				return nil, errors.New("entry outside the package")
			}
			if strings.Contains(file.Data.Encoding.Style, "gzip") {
				reader, err := zlib.NewReader(bytes.NewReader(raw[start:end]))
				if err != nil {
					return nil, err
				}
				return io.ReadAll(reader)
			}
			return raw[start:end], nil
		}
		return nil, fmt.Errorf("package has no %s", name)
	}
	encoded, err := read("PackageInfo")
	if err != nil {
		return info, nil, err
	}
	if err := xml.Unmarshal(encoded, &info); err != nil {
		return info, nil, err
	}
	payload, err := read("Payload")
	if err != nil {
		return info, nil, err
	}
	reader, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return info, nil, err
	}
	files, err := cpio(reader)
	return info, files, err
}

// cpio reads the portable ASCII (odc) archive.
func cpio(reader io.Reader) (map[string][]byte, error) {
	files := map[string][]byte{}
	header := make([]byte, 76)
	for {
		if _, err := io.ReadFull(reader, header); err != nil {
			return nil, err
		}
		if string(header[:6]) != "070707" {
			return nil, errors.New("payload is not an odc archive")
		}
		nameSize, err := strconv.ParseInt(string(header[59:65]), 8, 32)
		if err != nil || nameSize < 1 {
			return nil, errors.New("malformed payload name")
		}
		size, err := strconv.ParseInt(string(header[65:76]), 8, 64)
		if err != nil || size < 0 || size > 1<<30 {
			return nil, errors.New("malformed payload size")
		}
		name := make([]byte, nameSize)
		if _, err := io.ReadFull(reader, name); err != nil {
			return nil, err
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil, err
		}
		path := strings.TrimPrefix(strings.TrimRight(string(name), "\x00"), "./")
		if path == "TRAILER!!!" {
			return files, nil
		}
		if programs[path] != "" {
			files[path] = body
		}
	}
}
