// Package storemarker reads and writes the identity a package store's directory
// carries. Every node of one deployment must see the same directory, and a
// directory cannot say whose it is, so the store keeps a small file beside the
// packages. internal/nodes compares it with the identity in the database.
package storemarker

import (
	"errors"
	"io"
	"os"
	"strings"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// Name is the marker's file name. Package objects are named by 64 hexadecimal
// characters and both stores only ever open such a name, so the marker is
// never listed, served or counted as a package.
const Name = ".brewmdm-store-id"

// fileMode also proves that the directory keeps owner-only modes: a marker
// that comes back with any other mode is not accepted.
const fileMode = 0o400

// markerSize is a canonical UUID and a line end.
const markerSize = 37

// ErrUnavailable means the directory could not be read or written, or did not
// keep the marker as it was written.
var ErrUnavailable = errors.New("package store marker is unavailable")

// Identity is what a package store's storage says it is, wherever it is kept.
type Identity interface {
	// Read reports false for storage that carries no identity.
	Read() (uuid.UUID, bool, error)
	Write(uuid.UUID) error
}

// Marker is the identity file of one opened store directory.
type Marker struct{ root *os.Root }

// New returns the marker of the directory root holds open.
func New(root *os.Root) Marker { return Marker{root: root} }

// Read returns the directory's identity. A marker that is absent, damaged or
// not an owner read-only regular file identifies nothing and reads as absent.
func (marker Marker) Read() (uuid.UUID, bool, error) {
	if marker.root == nil {
		return uuid.Nil, false, ErrUnavailable
	}
	listed, err := marker.root.Lstat(Name)
	if errors.Is(err, os.ErrNotExist) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, ErrUnavailable
	}
	if listed.Mode() != fileMode || listed.Size() != markerSize {
		return uuid.Nil, false, nil
	}
	file, err := marker.root.Open(Name)
	if err != nil {
		return uuid.Nil, false, ErrUnavailable
	}
	content, readErr := io.ReadAll(io.LimitReader(file, markerSize+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return uuid.Nil, false, ErrUnavailable
	}
	id, found := Parse(content)
	return id, found, nil
}

// Format is a marker's whole content.
func Format(id uuid.UUID) []byte { return []byte(id.String() + "\n") }

// Parse reads a marker's whole content. Anything else identifies nothing.
func Parse(content []byte) (uuid.UUID, bool) {
	text, ended := strings.CutSuffix(string(content), "\n")
	id, err := canonicalid.Read(text)
	if err != nil || !ended {
		return uuid.Nil, false
	}
	return id, true
}

// Write makes id the directory's identity and confirms that it reads back. The
// file appears whole or not at all, and replaces any marker already there.
func (marker Marker) Write(id uuid.UUID) error {
	if marker.root == nil || id == uuid.Nil {
		return ErrUnavailable
	}
	suffix, err := uuid.NewRandom()
	if err != nil {
		return ErrUnavailable
	}
	temporary := Name + "-" + suffix.String()
	if err := marker.writeTemporary(temporary, id); err != nil {
		_ = marker.root.Remove(temporary)
		return ErrUnavailable
	}
	if err := marker.root.Rename(temporary, Name); err != nil {
		_ = marker.root.Remove(temporary)
		return ErrUnavailable
	}
	directory, err := marker.root.Open(".")
	if err != nil {
		return ErrUnavailable
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return ErrUnavailable
	}
	if stored, found, err := marker.Read(); err != nil || !found || stored != id {
		return ErrUnavailable
	}
	return nil
}

func (marker Marker) writeTemporary(name string, id uuid.UUID) error {
	file, err := marker.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(Format(id))
	modeErr := file.Chmod(fileMode)
	syncErr := file.Sync()
	return errors.Join(writeErr, modeErr, syncErr, file.Close())
}
