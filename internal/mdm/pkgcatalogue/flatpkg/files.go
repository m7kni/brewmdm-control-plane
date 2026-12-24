package flatpkg

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"
)

// Bounds on the one payload VerifyFiles reads into memory. A files-only
// package holds a few reviewed text files, so these are generous.
const (
	maxFilesPayloadBytes   = 16 << 20
	maxFilesPayloadEntries = 256
	cpioHeaderBytes        = 76
	cpioTrailer            = "TRAILER!!!"
)

// PackagedFile is one regular file a files-only package installs.
type PackagedFile struct {
	Path   string
	Size   int
	SHA256 [sha256.Size]byte
	UID    int
	GID    int
	Mode   int
}

// VerifyFiles applies the full archive verification to a package that only
// places regular files, and returns each file as the signed payload records
// it. A package that carries an install script, an app bundle, a link, a
// device, a set ID bit, a path others can write or an empty directory is
// refused, so the returned files are everything its payload installs.
// JavaScript in a Distribution is not read. The verdict names no inventory
// target.
func VerifyFiles(source io.ReaderAt, size int64, policy TrustPolicy, now time.Time) (Verdict, []PackagedFile, error) {
	var installed []PackagedFile
	verdict, err := verify(source, size, policy, nil, now, func(a archive, files []flatFile, info pkgInfoDocument) (Verdict, error) {
		if !validText(info.Identifier) || !validText(info.Version) {
			return Verdict{}, refuse(ReasonIdentity)
		}
		if len(info.Scripts) != 0 || len(bundleDefinitions(info)) != 0 || (info.PostinstallAction != "" && info.PostinstallAction != "none") {
			return Verdict{}, refuse(ReasonTarget)
		}
		payload, err := onlyPayload(files)
		if err != nil {
			return Verdict{}, err
		}
		stored, err := a.storedPayload(payload)
		if err != nil {
			return Verdict{}, err
		}
		if installed, err = payloadFiles(stored, info.InstallLocation); err != nil {
			return Verdict{}, err
		}
		return Verdict{InstallerIdentifier: info.Identifier, InstallerVersion: info.Version}, nil
	})
	if err != nil {
		return Verdict{}, nil, err
	}
	return verdict, installed, nil
}

// onlyPayload finds the one payload, and refuses any member beyond the package
// documents. That excludes the Scripts archive and Distribution resources.
func onlyPayload(files []flatFile) (*flatFile, error) {
	var payload *flatFile
	for i := range files {
		f := &files[i]
		if f.kind == "directory" && f.data == nil {
			continue
		}
		if f.kind != "file" || f.data == nil {
			return nil, refuse(ReasonTarget)
		}
		switch f.path[len(f.path)-1] {
		case "Distribution", "PackageInfo", "Bom":
		case "Payload":
			if payload != nil {
				return nil, refuse(ReasonTarget)
			}
			payload = f
		default:
			return nil, refuse(ReasonTarget)
		}
	}
	if payload == nil {
		return nil, refuse(ReasonTarget)
	}
	return payload, nil
}

// storedPayload reads the payload bytes the archived digest already covers.
// Apple's tools store them as they are, so another encoding is refused.
func (a archive) storedPayload(payload *flatFile) ([]byte, error) {
	ref, err := parseRef(payload.data.Offset, payload.data.Length)
	if err != nil {
		return nil, err
	}
	size, ok := parseUint(payload.data.Size)
	style := payload.data.Encoding.Style
	if !ok || size != ref.length || ref.length > maxFilesPayloadBytes || (style != "" && style != "application/octet-stream") {
		return nil, refuse(ReasonFormat)
	}
	return a.heap(ref)
}

// payloadFiles reads a gzip-compressed POSIX portable (odc) cpio archive, the
// form pkgbuild writes by default.
func payloadFiles(stored []byte, location string) ([]PackagedFile, error) {
	if location == "" {
		location = "/"
	}
	if !path.IsAbs(location) || strings.Contains(location, "..") {
		return nil, refuse(ReasonTarget)
	}
	reader, err := gzip.NewReader(bytes.NewReader(stored))
	if err != nil {
		return nil, refuse(ReasonFormat)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxFilesPayloadBytes+1))
	if err != nil || len(raw) > maxFilesPayloadBytes {
		return nil, refuse(ReasonFormat)
	}
	var files []PackagedFile
	var directories []string
	seen := map[string]bool{}
	for entries := 0; ; entries++ {
		entry, rest, err := nextCpioEntry(raw)
		if err != nil {
			return nil, err
		}
		raw = rest
		if entry.name == cpioTrailer {
			break
		}
		// "." is the install location itself.
		relative := strings.TrimPrefix(entry.name, "./")
		if entries >= maxFilesPayloadEntries || !fs.ValidPath(relative) {
			return nil, refuse(ReasonFormat)
		}
		target := path.Join(location, relative)
		// Neither set ID bits nor write access for anyone but root.
		if seen[target] || entry.uid != 0 || entry.mode&0o7022 != 0 {
			return nil, refuse(ReasonTarget)
		}
		seen[target] = true
		switch entry.mode & 0o170000 {
		case 0o040000:
			if len(entry.body) != 0 {
				return nil, refuse(ReasonFormat)
			}
			directories = append(directories, target)
		case 0o100000:
			files = append(files, PackagedFile{Path: target, Size: len(entry.body), SHA256: sha256.Sum256(entry.body), UID: entry.uid, GID: entry.gid, Mode: entry.mode & 0o7777})
		default:
			return nil, refuse(ReasonTarget)
		}
	}
	// Only block padding may follow the trailer.
	if len(bytes.Trim(raw, "\x00")) != 0 {
		return nil, refuse(ReasonFormat)
	}
	for _, directory := range directories {
		if !holdsFile(directory, files) {
			return nil, refuse(ReasonTarget)
		}
	}
	if len(files) == 0 {
		return nil, refuse(ReasonTarget)
	}
	return files, nil
}

func holdsFile(directory string, files []PackagedFile) bool {
	prefix := strings.TrimSuffix(directory, "/") + "/"
	for _, file := range files {
		if strings.HasPrefix(file.Path, prefix) {
			return true
		}
	}
	return false
}

type cpioEntry struct {
	name           string
	mode, uid, gid int
	body           []byte
}

func nextCpioEntry(raw []byte) (cpioEntry, []byte, error) {
	if len(raw) < cpioHeaderBytes || string(raw[:6]) != "070707" {
		return cpioEntry{}, nil, refuse(ReasonFormat)
	}
	valid := true
	octal := func(from, to int) int {
		value, err := strconv.ParseUint(string(raw[from:to]), 8, 40)
		valid = valid && err == nil
		return int(value) // #nosec G115 -- at most 40 bits.
	}
	entry := cpioEntry{mode: octal(18, 24), uid: octal(24, 30), gid: octal(30, 36)}
	nameSize, bodySize := octal(59, 65), octal(65, 76)
	raw = raw[cpioHeaderBytes:]
	if !valid || nameSize < 2 || nameSize > len(raw) || bodySize > len(raw)-nameSize || raw[nameSize-1] != 0 {
		return cpioEntry{}, nil, refuse(ReasonFormat)
	}
	entry.name = string(raw[:nameSize-1])
	entry.body = raw[nameSize : nameSize+bodySize]
	if strings.ContainsRune(entry.name, 0) {
		return cpioEntry{}, nil, refuse(ReasonFormat)
	}
	return entry, raw[nameSize+bodySize:], nil
}
