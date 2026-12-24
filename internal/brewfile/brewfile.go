// Package brewfile parses preserved Brewfile source into signed policy input.
package brewfile

import (
	"errors"
	"sort"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/brewfile/syntax"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var ErrUnsupportedDirective = syntax.ErrUnsupportedDirective

type Kind = syntax.Kind
type Entry = syntax.Entry

const (
	KindBrew = syntax.KindBrew
	KindCask = syntax.KindCask
	KindTap  = syntax.KindTap
)

type Document syntax.Document

func Parse(source string) (Document, error) {
	document, err := syntax.Parse(source)
	return Document(document), err
}
func (document Document) Render() string { return document.Source }

func (document Document) Compile(authoritative bool) (protocol.EffectivePolicyPayloadV2, error) {
	formulae, casks, taps := []string{}, []string{}, []string{}
	for _, entry := range document.Entries {
		if entry.Value == "" {
			return protocol.EffectivePolicyPayloadV2{}, errors.New("brewfile entry is empty")
		}
		switch entry.Kind {
		case KindBrew:
			formulae = append(formulae, packageIdentity("homebrew/core", entry.Value))
		case KindCask:
			casks = append(casks, packageIdentity("homebrew/cask", entry.Value))
		case KindTap:
			taps = append(taps, entry.Value)
		default:
			return protocol.EffectivePolicyPayloadV2{}, errors.New("brewfile has an unsupported entry")
		}
	}
	formulae, casks, taps = unique(formulae), unique(casks), unique(taps)
	payload := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: formulae, Prohibited: []string{}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: casks, Prohibited: []string{}}}
	if authoritative {
		payload.Formulae.Admission, payload.Formulae.Allowed = protocol.EffectivePolicyAdmissionV2Allowlist, append([]string(nil), formulae...)
		payload.Casks.Admission, payload.Casks.Allowed = protocol.EffectivePolicyAdmissionV2Allowlist, append([]string(nil), casks...)
	}
	if len(taps) > 0 {
		payload.AllowedTaps = &taps
	}
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
		return protocol.EffectivePolicyPayloadV2{}, err
	}
	return payload, nil
}

// CompileInto retains existing signed terms and adds the declared packages under
// the names Homebrew reports; the Brewfile keeps its own spelling. Default Brewfiles add requirements;
// explicit authoritative mode owns only package admission lists.
func (document Document) CompileInto(current protocol.EffectivePolicyPayloadV2, authoritative bool) (protocol.EffectivePolicyPayloadV2, error) {
	compiled, err := document.Compile(authoritative)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, err
	}
	compiled, _ = policyname.Shorten(compiled)
	if current.SchemaRevision == "" {
		current.SchemaRevision = "brewmdm.effective-policy/v2"
	}
	current.Formulae.Required = unique(append(current.Formulae.Required, compiled.Formulae.Required...))
	current.Casks.Required = unique(append(current.Casks.Required, compiled.Casks.Required...))
	if authoritative {
		current.Formulae.Admission, current.Formulae.Allowed = compiled.Formulae.Admission, unique(append(append(current.Formulae.Allowed, current.Formulae.Required...), compiled.Formulae.Allowed...))
		current.Casks.Admission, current.Casks.Allowed = compiled.Casks.Admission, unique(append(append(current.Casks.Allowed, current.Casks.Required...), compiled.Casks.Allowed...))
	}
	if compiled.AllowedTaps != nil {
		taps := []string{}
		if current.AllowedTaps != nil {
			taps = append(taps, (*current.AllowedTaps)...)
		}
		taps = unique(append(taps, (*compiled.AllowedTaps)...))
		current.AllowedTaps = &taps
	}
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(current); err != nil {
		return protocol.EffectivePolicyPayloadV2{}, err
	}
	return current, nil
}
func packageIdentity(defaultTap, value string) string {
	if strings.Count(value, "/") == 2 {
		return value
	}
	return defaultTap + "/" + value
}
func unique(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
