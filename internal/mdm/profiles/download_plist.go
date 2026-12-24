package profiles

import (
	"bytes"
	"encoding/xml"
	"regexp"
)

var downloadXMLHeader = regexp.MustCompile(`^version\s*=\s*(?:"1\.0"|'1\.0')(?:\s+encoding\s*=\s*(?i:"utf-8"|'utf-8'))?(?:\s+standalone\s*=\s*(?:"yes"|"no"|'yes'|'no'))?\s*$`)
var downloadPlistDoctype = regexp.MustCompile(`^DOCTYPE\s+plist\s+PUBLIC\s+(?:"-//Apple(?: Computer)?//DTD PLIST 1\.0//EN"|'-//Apple(?: Computer)?//DTD PLIST 1\.0//EN')\s+(?:"http://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd"|'http://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd')\s*$`)

func parseDownloadProfilePlist(raw []byte) (profileContainer, error) {
	if HasAttachedCMSSignature(raw) {
		return profileContainer{}, ErrSignedProfile
	}
	return readProfilePlist(&downloadPlistReader{decoder: xml.NewDecoder(bytes.NewReader(raw))})
}

// An attachment includes every original byte. Reject XML comments and other
// ignored markup rather than returning content outside the settings the plist
// parser inspected. Ordinary Apple plist framing and whitespace are preserved.
// This policy applies only to downloads, not profile validation or dispatch.
type downloadPlistReader struct {
	decoder               *xml.Decoder
	header, doctype, root bool
}

func (r *downloadPlistReader) Token() (xml.Token, error) {
	token, err := r.decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case xml.Comment:
		return nil, ErrInvalidProfile
	case xml.ProcInst:
		if r.header || r.doctype || r.root || value.Target != "xml" || !downloadXMLHeader.Match(value.Inst) {
			return nil, ErrInvalidProfile
		}
		r.header = true
	case xml.Directive:
		if r.doctype || r.root || !downloadPlistDoctype.Match(value) {
			return nil, ErrInvalidProfile
		}
		r.doctype = true
	case xml.StartElement:
		if !r.root {
			r.root = true
			if len(value.Attr) > 1 || len(value.Attr) == 1 && value.Attr[0] != (xml.Attr{Name: xml.Name{Local: "version"}, Value: "1.0"}) {
				return nil, ErrInvalidProfile
			}
		}
	}
	return token, nil
}
