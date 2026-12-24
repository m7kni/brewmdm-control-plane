// Package cataloguepresentation validates self-service text and icons for both catalogues.
package cataloguepresentation

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image/png"
	"strings"
	"unicode"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/raster"
)

var errInvalid = errors.New("invalid catalogue presentation")

// Presentation is optional display data. It never carries installer or offer authority.
type Presentation struct {
	Description string `json:"description,omitempty"`
	Category    string `json:"category,omitempty"`
	IconPNG     []byte `json:"iconPNG,omitempty"`
}

func cleanPresentationText(value string, limit int, multiline bool) (string, bool) {
	value = strings.TrimSpace(value)
	return value, len(value) <= limit && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) && (!multiline || r != '\n')
	})
}

// ValidPresentationText reports whether value is a present presentation text
// as stored and as managed catalogue v2 carries it: not empty, trimmed, valid
// UTF-8 within limit bytes, with no control character except a line feed
// where multiline allows one.
func ValidPresentationText(value string, limit int, multiline bool) bool {
	clean, ok := cleanPresentationText(value, limit, multiline)
	return ok && clean != "" && clean == value
}

// Clean validates display text and re-encodes a bounded PNG for storage.
func Clean(description, category, icon string) (Presentation, error) {
	limits := adminapi.CataloguePresentationLimitsV1()
	description, validDescription := cleanPresentationText(description, limits.DescriptionUTF8Bytes, true)
	category, validCategory := cleanPresentationText(category, limits.CategoryUTF8Bytes, false)
	if !validDescription || !validCategory {
		return Presentation{}, errInvalid
	}
	out := Presentation{Description: description, Category: category}
	if icon == "" {
		return out, nil
	}
	if len(icon) > base64.StdEncoding.EncodedLen(limits.IconPNGBytes) {
		return Presentation{}, errInvalid
	}
	data, err := base64.StdEncoding.Strict().DecodeString(icon)
	// The shared raster check bounds the allocation before decoding. Encode only
	// the pixels again, not the supplied file's chunks or trailing data.
	if err != nil || base64.StdEncoding.EncodeToString(data) != icon || raster.BoundedFormat(data, uint64(limits.IconPNGBytes), uint64(limits.IconDimensionPixels)) != "png" { // #nosec G115 -- limits are positive embedded constants.
		return Presentation{}, errInvalid
	}
	decoded, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return Presentation{}, errInvalid
	}
	var clean bytes.Buffer
	if err := png.Encode(&clean, decoded); err != nil || clean.Len() > limits.IconPNGBytes {
		return Presentation{}, errInvalid
	}
	out.IconPNG = clean.Bytes()
	return out, nil
}
