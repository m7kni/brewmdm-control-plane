package main

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
)

// assetKeyMetadata is Apple's per-key asset metadata for declarations, keyed by
// declaration payload type and then generated key path (the path the builder
// catalogue uses for the same key).
type assetKeyMetadata map[string]map[string][]string

// collectAssetKeyMetadata gathers assettypes and asset-content-types from the
// declaration keys. Two schema files that give one key different lists, or an
// assettypes entry naming no asset declaration in the pinned schema, fail
// generation: save validation trusts these lists, so they must be exact.
func collectAssetKeyMetadata(items []item) (types, contentTypes assetKeyMetadata, err error) {
	assets := map[string]bool{}
	for _, candidate := range items {
		if candidate.family.name == "declaration" && candidate.path == "" && candidate.class == "asset" {
			assets[candidate.name] = true
		}
	}
	types, contentTypes = assetKeyMetadata{}, assetKeyMetadata{}
	add := func(into assetKeyMetadata, candidate item, values []string) error {
		if len(values) == 0 {
			return nil
		}
		values = slices.Clone(values)
		sort.Strings(values)
		values = slices.Compact(values)
		if into[candidate.name] == nil {
			into[candidate.name] = map[string][]string{}
		}
		if existing, ok := into[candidate.name][candidate.path]; ok && !slices.Equal(existing, values) {
			return fmt.Errorf("declaration %s key %s has conflicting asset metadata %q and %q", candidate.name, candidate.path, existing, values)
		}
		into[candidate.name][candidate.path] = values
		return nil
	}
	for _, candidate := range items {
		if candidate.family.name != "declaration" || candidate.path == "" {
			continue
		}
		for _, assetType := range candidate.assetTypes {
			if !assets[assetType] {
				return nil, nil, fmt.Errorf("declaration %s key %s names unknown asset type %q", candidate.name, candidate.path, assetType)
			}
		}
		if err := add(types, candidate, candidate.assetTypes); err != nil {
			return nil, nil, err
		}
		if err := add(contentTypes, candidate, candidate.assetContentTypes); err != nil {
			return nil, nil, err
		}
	}
	return types, contentTypes, nil
}

func renderAssetKeyMetadata(output *bytes.Buffer, items []item) error {
	types, contentTypes, err := collectAssetKeyMetadata(items)
	if err != nil {
		return err
	}
	fmt.Fprintln(output, "\n// AssetReferenceTypes is Apple's assettypes metadata: for a declaration")
	fmt.Fprintln(output, "// payload type and generated key path, the asset declaration types the key")
	fmt.Fprintln(output, "// may name.")
	writeAssetKeyMetadata(output, "AssetReferenceTypes", types)
	fmt.Fprintln(output, "\n// AssetContentTypes is Apple's asset-content-types metadata, keyed the same")
	fmt.Fprintln(output, "// way: the media types the data behind that key may have. On an asset")
	fmt.Fprintln(output, "// declaration's Reference it constrains the delivered asset itself.")
	writeAssetKeyMetadata(output, "AssetContentTypes", contentTypes)
	return nil
}

func writeAssetKeyMetadata(output *bytes.Buffer, name string, metadata assetKeyMetadata) {
	fmt.Fprintf(output, "var %s = map[string]map[string][]string{\n", name)
	payloadTypes := make([]string, 0, len(metadata))
	for payloadType := range metadata {
		payloadTypes = append(payloadTypes, payloadType)
	}
	sort.Strings(payloadTypes)
	for _, payloadType := range payloadTypes {
		fmt.Fprintf(output, "\t%q: {\n", payloadType)
		paths := make([]string, 0, len(metadata[payloadType]))
		for path := range metadata[payloadType] {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		for _, path := range paths {
			fmt.Fprintf(output, "\t\t%q: {%s},\n", path, quoteStrings(metadata[payloadType][path]))
		}
		fmt.Fprintln(output, "\t},")
	}
	fmt.Fprintln(output, "}")
}
