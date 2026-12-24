package pkgcatalogue

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

const zipLocalHeader = "PK\x03\x04"

type archiveProvenance struct {
	downloadOrigin     string
	requestedURLDigest [sha256.Size]byte
	archiveDigest      [sha256.Size]byte
}

// admitZIP quarantines the outer ZIP but never publishes it. Only the one
// selected member is decompressed, straight into normal package admission.
// No archive path becomes a local path or a device download URL.
func (s *Service) admitZIP(ctx, fetchCtx context.Context, who actor, itemID uuid.UUID, target itemTarget, now time.Time, body io.Reader, length int64, declared *[sha256.Size]byte, expectedVersion string, provenance archiveProvenance) (Revision, bool, error) {
	limits, err := LimitsV1()
	if err != nil {
		return Revision{}, false, err
	}
	bound := min(s.maxBytes, limits.ZIPBytes)
	if length > bound {
		return Revision{}, false, s.refuse(ctx, who, itemID, "size", nil)
	}
	outer, err := s.store.receive(body, bound)
	if errors.Is(err, errTooLarge) {
		return Revision{}, false, s.refuse(ctx, who, itemID, "size", nil)
	}
	if err != nil {
		return Revision{}, false, err
	}
	defer outer.discard()

	expectedMember, err := reviewedMember(target)
	if err != nil {
		return Revision{}, false, err
	}
	member, err := uniqueZIPPackage(fetchCtx, outer.file, outer.size, limits.ZIPDirectoryBytes, expectedMember)
	if err != nil {
		if fetchCtx.Err() != nil {
			return Revision{}, false, fetchCtx.Err()
		}
		return Revision{}, false, s.refuse(ctx, who, itemID, flatpkg.ReasonFormat, nil)
	}
	if member.UncompressedSize64 > uint64(bound) { // #nosec G115 -- a positive receive bound was required above.
		return Revision{}, false, s.refuse(ctx, who, itemID, "size", nil)
	}
	reader, err := member.Open()
	if err != nil {
		if fetchCtx.Err() != nil {
			return Revision{}, false, fetchCtx.Err()
		}
		return Revision{}, false, s.refuse(ctx, who, itemID, flatpkg.ReasonFormat, nil)
	}
	defer func() { _ = reader.Close() }()
	// ZIP's reader checks the exact declared size and CRC while receiving.
	// The cast is safe after checking against the positive int64 bound.
	provenance.archiveDigest = outer.digest
	revision, created, err := s.admit(ctx, who, itemID, target, now, reader, int64(member.UncompressedSize64), declared, admissionSource{archive: &provenance}, expectedVersion) // #nosec G115 -- bounded above.
	if errors.Is(err, ErrInvalid) {
		if fetchCtx.Err() != nil {
			return Revision{}, false, fetchCtx.Err()
		}
		return Revision{}, false, s.refuse(ctx, who, itemID, flatpkg.ReasonFormat, nil)
	}
	return revision, created, err
}

// reviewedMember is the inner package name a shipped title definition names
// for this item, or empty when the item matches no archive definition and the
// archive's only package is taken as it is.
func reviewedMember(target itemTarget) (string, error) {
	shipped, err := titles.Shipped()
	if err != nil {
		return "", err
	}
	for _, title := range shipped {
		if title.Archive != nil && target.matchesTitle(title) {
			return title.Archive.Member, nil
		}
	}
	return "", nil
}

// uniqueZIPPackage selects the archive's one PKG. A non-empty member must be
// that package's exact file name, in any folder.
func uniqueZIPPackage(ctx context.Context, body io.ReaderAt, size, directoryBytes int64, member string) (*zip.File, error) {
	// The standard library reads only directory metadata in NewReader. Limit
	// those reads separately; afterwards only the selected member is read.
	source := &zipSource{ctx: ctx, body: body, remaining: directoryBytes, indexing: true}
	archive, err := zip.NewReader(source, size)
	if err != nil {
		return nil, err
	}
	source.indexing = false
	var selected *zip.File
	for _, file := range archive.File {
		name := strings.TrimSuffix(file.Name, "/")
		if name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "\\\x00") {
			return nil, zip.ErrFormat
		}
		if !strings.EqualFold(path.Ext(name), ".pkg") {
			continue
		}
		if selected != nil || !file.Mode().IsRegular() || strings.HasSuffix(file.Name, "/") ||
			file.UncompressedSize64 == 0 || file.CompressedSize64 > uint64(size) || // #nosec G115 -- zip.NewReader accepted size.
			file.Flags&1 != 0 || (file.Method != zip.Store && file.Method != zip.Deflate) {
			return nil, zip.ErrFormat
		}
		selected = file
	}
	if selected == nil || (member != "" && path.Base(strings.TrimSuffix(selected.Name, "/")) != member) {
		return nil, zip.ErrFormat
	}
	return selected, nil
}

type zipSource struct {
	ctx       context.Context
	body      io.ReaderAt
	remaining int64
	indexing  bool
}

func (s *zipSource) ReadAt(p []byte, off int64) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if s.indexing {
		if int64(len(p)) > s.remaining {
			return 0, zip.ErrFormat
		}
		s.remaining -= int64(len(p))
	}
	return s.body.ReadAt(p, off)
}
