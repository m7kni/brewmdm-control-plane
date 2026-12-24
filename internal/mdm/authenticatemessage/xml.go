package authenticatemessage

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

type xmlFrame struct {
	kind    string
	text    strings.Builder
	keys    map[string]struct{}
	key     string
	pending bool
	child   bool
	root    bool
}

// Streaming, iterative grammar validation: dictionary keys are checked before
// any value can overwrite them. Stack, key sets and scalar text are all bounded
// by the wire input; no recursive decoder or independent nesting limit is used.
func decodeXML(body []byte) (map[string]scalar, error) {
	decoder := xml.NewDecoder(bytes.NewReader(body))
	fields := make(map[string]scalar)
	var stack []*xmlFrame
	started, finished := false, false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			if finished && len(stack) == 0 {
				return fields, nil
			}
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, ErrInvalid
		}
		switch t := token.(type) {
		case xml.StartElement:
			if finished || t.Name.Space != "" {
				return nil, ErrInvalid
			}
			kind := t.Name.Local
			frame := &xmlFrame{kind: kind}
			if len(stack) == 0 {
				if started || (kind != "plist" && kind != "dict") {
					return nil, ErrInvalid
				}
				started = true
				frame.root = kind == "dict"
			} else {
				parent := stack[len(stack)-1]
				switch parent.kind {
				case "plist":
					if parent.child || kind != "dict" {
						return nil, ErrInvalid
					}
					parent.child = true
					frame.root = true
				case "dict":
					if (kind == "key") == parent.pending {
						return nil, ErrInvalid
					}
				case "array":
					if kind == "key" || kind == "plist" {
						return nil, ErrInvalid
					}
				default:
					return nil, ErrInvalid
				}
			}
			switch kind {
			case "dict":
				frame.keys = make(map[string]struct{})
			case "plist":
				if len(stack) != 0 {
					return nil, ErrInvalid
				}
			case "array", "key", "string", "integer", "real", "true", "false", "data", "date":
			default:
				return nil, ErrInvalid
			}
			stack = append(stack, frame)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, ErrInvalid
			}
			frame := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			value := scalar{kind: frame.kind}
			switch frame.kind {
			case "dict":
				if frame.pending {
					return nil, ErrInvalid
				}
			case "plist":
				if !frame.child {
					return nil, ErrInvalid
				}
			case "array":
			default:
				text := frame.text.String()
				if !validXMLScalar(frame.kind, text) {
					return nil, ErrInvalid
				}
				if frame.kind == "string" || frame.kind == "key" {
					value.text = text
				}
			}
			if len(stack) == 0 {
				finished = true
				continue
			}
			parent := stack[len(stack)-1]
			if parent.kind == "dict" {
				if frame.kind == "key" {
					if _, exists := parent.keys[value.text]; exists {
						return nil, ErrInvalid
					}
					parent.keys[value.text] = struct{}{}
					parent.key = value.text
					parent.pending = true
				} else {
					if parent.root {
						fields[parent.key] = value
					}
					parent.key = ""
					parent.pending = false
				}
			}
		case xml.CharData:
			if len(stack) == 0 {
				if len(bytes.TrimSpace(t)) != 0 {
					return nil, ErrInvalid
				}
				continue
			}
			frame := stack[len(stack)-1]
			switch frame.kind {
			case "dict", "array", "plist":
				if len(bytes.TrimSpace(t)) != 0 {
					return nil, ErrInvalid
				}
			default:
				frame.text.Write(t)
			}
		case xml.Comment:
		case xml.ProcInst, xml.Directive:
			// Apple XML headers/DOCTYPE are accepted, never resolved. XML Decoder has
			// no network/entity loader. Directives inside a value are not plist data.
			if started {
				return nil, ErrInvalid
			}
		default:
			return nil, ErrInvalid
		}
	}
}

func validXMLScalar(kind, text string) bool {
	switch kind {
	case "key", "string":
		return true
	case "true", "false":
		return strings.TrimSpace(text) == ""
	case "integer":
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "-") {
			_, err := strconv.ParseInt(text, 10, 64)
			return err == nil
		}
		_, err := strconv.ParseUint(text, 10, 64)
		return err == nil
	case "real":
		_, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
		return err == nil
	case "date":
		_, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(text))
		return err == nil
	case "data":
		text = strings.Map(func(r rune) rune {
			if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
				return -1
			}
			return r
		}, text)
		_, err := base64.StdEncoding.DecodeString(text)
		return err == nil
	}
	return false
}
