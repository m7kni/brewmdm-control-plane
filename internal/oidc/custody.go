package oidc

import (
	"context"
	"net/url"
	"strings"
	"unicode/utf8"
)

// ResolvedClientSecret attests the exact immutable custody coordinates that
// produced Material. Callers reject substitutions before using the plaintext.
type ResolvedClientSecret struct {
	Reference      string
	VersionLocator string
	Material       []byte
}

type ClientSecretResolver interface {
	ResolveOIDCClientSecret(context.Context, string, string) (ResolvedClientSecret, error)
}

type staticClientSecretResolver struct {
	binding  ClientSecretBinding
	material []byte
}

func NewStaticClientSecretResolver(binding ClientSecretBinding, material []byte) (ClientSecretResolver, error) {
	if !validClientSecretBinding(binding) || len(material) == 0 {
		return nil, ErrConfiguration
	}
	return &staticClientSecretResolver{binding: binding, material: append([]byte(nil), material...)}, nil
}

func (resolver *staticClientSecretResolver) ResolveOIDCClientSecret(ctx context.Context, reference, versionLocator string) (ResolvedClientSecret, error) {
	if resolver == nil || ctx == nil || ctx.Err() != nil || reference != resolver.binding.Reference || versionLocator != resolver.binding.VersionLocator {
		return ResolvedClientSecret{}, ErrUnavailable
	}
	return ResolvedClientSecret{Reference: reference, VersionLocator: versionLocator, Material: append([]byte(nil), resolver.material...)}, nil
}

// ResolvedAttemptKey attests one immutable opaque server-custody reference.
// Its reference and material never enter PostgreSQL or browser responses.
type ResolvedAttemptKey struct {
	Reference string
	Material  []byte
}

type AttemptKeyCustody interface {
	ResolveOIDCAttemptKey(context.Context, string) (ResolvedAttemptKey, error)
}

type staticAttemptKeyCustody struct {
	reference string
	material  []byte
}

func NewStaticAttemptKeyCustody(reference string, material []byte) (AttemptKeyCustody, error) {
	if !validAttemptKeyReference(reference) || len(material) != DefaultLimits().AuthorizationAttemptKeyBytes {
		return nil, ErrConfiguration
	}
	return &staticAttemptKeyCustody{reference: reference, material: append([]byte(nil), material...)}, nil
}

func (custody *staticAttemptKeyCustody) ResolveOIDCAttemptKey(ctx context.Context, reference string) (ResolvedAttemptKey, error) {
	if custody == nil || ctx == nil || ctx.Err() != nil || reference != custody.reference {
		return ResolvedAttemptKey{}, ErrUnavailable
	}
	return ResolvedAttemptKey{Reference: reference, Material: append([]byte(nil), custody.material...)}, nil
}

func validClientSecretBinding(binding ClientSecretBinding) bool {
	return validClientSecretReference(binding.Reference) && validVersionLocator(binding.VersionLocator)
}

func validClientSecretReference(reference string) bool {
	if !utf8.ValidString(reference) || len(reference) > DefaultLimits().ImmutableSecretReferenceUTF8Bytes {
		return false
	}
	parsed, err := url.Parse(reference)
	if err != nil || parsed.Scheme != "secret" || parsed.Host != "oidc" || parsed.User != nil || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != reference {
		return false
	}
	id := strings.TrimPrefix(parsed.Path, "/")
	return parsed.Path == "/"+id && validUnreservedIdentifier(id)
}

func validAttemptKeyReference(reference string) bool {
	if !utf8.ValidString(reference) || len(reference) > DefaultLimits().AuthorizationAttemptKeyReferenceUTF8Bytes {
		return false
	}
	parsed, err := url.Parse(reference)
	if err != nil || parsed.Scheme != "attempt-key" || parsed.Host != "oidc" || parsed.User != nil || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != reference {
		return false
	}
	segments := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	return len(segments) == 3 && validUnreservedIdentifier(segments[0]) && segments[1] == "version" && validCanonicalPositiveDecimal(segments[2])
}

func validVersionLocator(locator string) bool {
	const prefix = "version/"
	return utf8.ValidString(locator) && len(locator) <= DefaultLimits().ImmutableSecretVersionUTF8Bytes &&
		strings.HasPrefix(locator, prefix) && validCanonicalPositiveDecimal(strings.TrimPrefix(locator, prefix))
}

func validCanonicalPositiveDecimal(value string) bool {
	if value == "" || value[0] == '0' {
		return false
	}
	for _, character := range []byte(value) {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func validUnreservedIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("-._~", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func resolveClientSecret(ctx context.Context, resolver ClientSecretResolver, binding ClientSecretBinding) ([]byte, error) {
	if resolver == nil || !validClientSecretBinding(binding) {
		return nil, ErrUnavailable
	}
	resolved, err := resolver.ResolveOIDCClientSecret(ctx, binding.Reference, binding.VersionLocator)
	if err != nil || resolved.Reference != binding.Reference || resolved.VersionLocator != binding.VersionLocator || len(resolved.Material) == 0 {
		if resolved.Material != nil {
			clear(resolved.Material)
		}
		return nil, ErrUnavailable
	}
	return resolved.Material, nil
}

func resolveAttemptKey(ctx context.Context, custody AttemptKeyCustody, reference string) ([]byte, error) {
	if custody == nil || !validAttemptKeyReference(reference) {
		return nil, ErrUnavailable
	}
	resolved, err := custody.ResolveOIDCAttemptKey(ctx, reference)
	if err != nil || resolved.Reference != reference || len(resolved.Material) != DefaultLimits().AuthorizationAttemptKeyBytes {
		if resolved.Material != nil {
			clear(resolved.Material)
		}
		return nil, ErrUnavailable
	}
	return resolved.Material, nil
}
