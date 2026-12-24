package packagebucket

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
)

// CopyResult counts one directory's packages. Damaged names the files whose
// bytes do not match their name; they are left where they are.
type CopyResult struct {
	Copied  int      `json:"copied"`
	Present int      `json:"alreadyPresent"`
	Damaged []string `json:"damaged"`
}

var objectName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// CopyDirectory puts every package of a store directory into the bucket and
// reads each one back to check its digest. It changes nothing in the directory
// and can be run again: a package that is there and intact is only checked.
// The directory's marker and unfinished uploads are not packages.
func (store *Store) CopyDirectory(directory string) (CopyResult, error) {
	result := CopyResult{Damaged: []string{}}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return result, err
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return result, err
	}
	for _, entry := range entries {
		if !objectName.MatchString(entry.Name()) {
			continue
		}
		present, err := store.copyFile(root, entry.Name())
		switch {
		case errors.Is(err, errDamagedFile):
			result.Damaged = append(result.Damaged, entry.Name())
		case err != nil:
			return result, err
		case present:
			result.Present++
		default:
			result.Copied++
		}
	}
	return result, nil
}

var errDamagedFile = errors.New("package file does not match its name")

func (store *Store) copyFile(root *os.Root, name string) (bool, error) {
	listed, err := root.Lstat(name)
	if err != nil {
		return false, err
	}
	if !listed.Mode().IsRegular() || listed.Size() == 0 {
		return false, errDamagedFile
	}
	file, err := root.Open(name)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return false, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	if hex.EncodeToString(digest[:]) != name {
		return false, errDamagedFile
	}
	err = store.Get(digest, size, io.Discard)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDamaged) {
		return false, err
	}
	if err := store.Put(digest, file, size); err != nil {
		return false, err
	}
	return false, store.Get(digest, size, io.Discard)
}
