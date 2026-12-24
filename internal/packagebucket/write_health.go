package packagebucket

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"syscall"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

var (
	ErrNoRoom      = errors.New("package store has no room")
	ErrNotWritable = errors.New("package store cannot be written")
)

// Keep the recovery instructions the same in the API and server log.
const (
	NoRoomMessage      = "The package store has no room. Free space or increase its quota, then retry."
	NotWritableMessage = "The package store cannot be written. Check the mount, permissions and bucket access, then retry."
)

// Destination distinguishes a failed write from an interrupted upload.
// In particular a reader can return the same error as the filesystem.
type Destination struct {
	Writer io.Writer
	Err    error
}

func (d *Destination) Write(p []byte) (int, error) {
	n, err := d.Writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	d.Err = err
	return n, err
}

// WriteFailure preserves the caller's unavailable classification without
// disclosing a local path or an object storage response.
func WriteFailure(unavailable, cause error) error {
	if errors.Is(cause, syscall.ENOSPC) || errors.Is(cause, syscall.EDQUOT) {
		return errors.Join(unavailable, ErrNoRoom)
	}
	return errors.Join(unavailable, ErrNotWritable)
}

// WriteHealth remembers a failed write on this node until that same store
// publishes successfully. Reads and validation failures prove nothing.
type WriteHealth struct{ last atomic.Pointer[error] }

func (h *WriteHealth) Observe(err error) {
	if h == nil {
		return
	}
	if err == nil {
		h.last.Store(nil)
		return
	}
	var fault error
	var message string
	switch {
	case errors.Is(err, ErrNoRoom):
		fault, message = ErrNoRoom, NoRoomMessage
	case errors.Is(err, ErrNotWritable):
		fault, message = ErrNotWritable, NotWritableMessage
	default:
		return
	}
	if old := h.last.Swap(&fault); old == nil || !errors.Is(*old, fault) {
		obs.Logger(context.Background()).Error(message)
	}
}

func (h *WriteHealth) Fault() error {
	if fault := h.last.Load(); fault != nil {
		return *fault
	}
	return nil
}
