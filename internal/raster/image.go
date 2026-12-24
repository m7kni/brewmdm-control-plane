// Package raster bounds image metadata before any allocation of pixel data.
package raster

import (
	"bytes"
	"image"
	_ "image/jpeg" // Settings wallpaper supports JPEG.
	_ "image/png"  // Settings wallpaper and catalogue presentation support PNG.
)

// BoundedFormat returns the raster format only after checking the file size and each dimension.
// It does not verify pixel data; callers that store a normalised image must also decode it.
func BoundedFormat(data []byte, maxBytes, maxDimension uint64) string {
	if len(data) == 0 || uint64(len(data)) > maxBytes {
		return ""
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") || config.Width <= 0 || config.Height <= 0 ||
		uint64(config.Width) > maxDimension || uint64(config.Height) > maxDimension {
		return ""
	}
	return format
}
