// Command mdmschemagen emits deterministic Go types and legality metadata from
// the pinned Apple device-management schema revision.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

type family struct {
	name      string
	directory string
	constant  string
	prefix    string
}

var families = []family{
	{"command", "mdm/commands", "FamilyCommand", "Command"},
	{"checkin", "mdm/checkin", "FamilyCheckIn", "CheckIn"},
	{"profile", "mdm/profiles", "FamilyProfile", "Profile"},
	{"declaration", "declarative/declarations", "FamilyDeclaration", "Declaration"},
	{"status-item", "declarative/status", "FamilyStatusItem", "StatusItem"},
	{"error", "mdm/errors", "FamilyError", "Error"},
}

type item struct {
	family       family
	name         string
	path         string
	support      []support
	keys         *yaml.Node
	responseKeys *yaml.Node
	wireName     string
	valueType    string
	presence     string
	defaultValue string
	rangeList    []string
	content      string
	arrayItem    string
	title        string
	minimum      string
	maximum      string
	// assetTypes is Apple's assettypes list on a key that names an asset
	// declaration; assetContentTypes is its asset-content-types list, the media
	// types the referenced (or, on an asset's Reference, the delivered) data may
	// have. Both are nil when Apple states none.
	assetTypes        []string
	assetContentTypes []string
	// subkeys is the resolved YAML node of a key's subkeys. Apple reuses one node
	// for a recursive value (a Safari bookmark inside a folder), so a key whose
	// node is already its ancestor's repeats that ancestor's keys.
	subkeys *yaml.Node
	// class is the declaration subdirectory (configurations, activations,
	// assets, management) or "profile"; set only on payload roots.
	class string
	// source is the schema file stem. Several Apple schema files can share one
	// payload type (com.apple.MCX variants), so the builder keys on it.
	source string
	// segments is path as true wire-key segments. A profile, command, check-in
	// or declaration key is one segment even when it holds dots
	// (com.apple.EnergySaver.desktop.ACPower); a status item's dotted name is
	// several, because Apple nests it on the wire. A command response's leading
	// "response" segment is synthetic, not a wire key. Placeholder segments are
	// schema names, not wire keys: an array element's name (status_value,
	// QueriesItem) and ANY for a free-form key.
	segments []string
}

type typeDef struct {
	name   string
	fields []field
}

type field struct {
	name, wireName, typeName string
	optional                 bool
}

type support struct {
	os, introduced, deprecated, removed, userEnrollment, accessRight string
	deviceChannel, userChannel                                       *bool
	allowedEnrollments, allowedScopes                                []string
	supervised, requiresADE                                          *bool
	sharedIPadMode                                                   string
	sharedIPadDeviceChannel, sharedIPadUserChannel                   *bool
	sharedIPadAllowedScopes                                          []string
	// multiple is Apple's statement that several copies of a payload can be
	// installed. It is a fact about the payload, so only payload roots carry it.
	multiple *bool
}

func main() {
	revision := flag.String("revision", "", "immutable upstream revision")
	source := flag.String("source", "", "existing device-management checkout")
	output := flag.String("output", "", "generated Go output")
	editorOutput := flag.String("editor-output", "", "generated PPPC editor descriptor output")
	editorFixtureOutput := flag.String("editor-fixture-output", "", "generated PPPC browser fixture output")
	sysextEditorOutput := flag.String("sysext-editor-output", "", "generated system-extensions editor descriptor output")
	sysextFixtureOutput := flag.String("sysext-editor-fixture-output", "", "generated system-extensions browser fixture output")
	fileVaultEditorOutput := flag.String("filevault-editor-output", "", "generated FileVault editable-field descriptor output")
	fileVaultFixtureOutput := flag.String("filevault-editor-fixture-output", "", "generated FileVault browser fixture output")
	baselineEditorDirectory := flag.String("baseline-editor-directory", "", "generated security baseline Go descriptor directory")
	baselineBrowserOutput := flag.String("baseline-browser-output", "", "generated security baseline TypeScript descriptors")
	profileBaselineDirectory := flag.String("profile-baseline-editor-directory", "", "generated profile baseline Go descriptor directory")
	profileBaselineBrowser := flag.String("profile-baseline-browser-output", "", "generated profile baseline browser descriptors")
	builderCatalogueOutput := flag.String("builder-catalogue-output", "", "generated configuration-builder catalogue (every declaration and profile type)")
	flag.Parse()
	if *revision == "" || *output == "" {
		fatal(errors.New("revision and output are required"))
	}
	checkout, cleanup, err := schemaSource(*source, *revision)
	if err != nil {
		fatal(err)
	}
	cleanup()
	items, err := collect(checkout.inputs)
	if err != nil {
		fatal(err)
	}
	if *fileVaultEditorOutput != "" || *fileVaultFixtureOutput != "" {
		if err := writeFileVaultEditor(*revision, items, *fileVaultEditorOutput, *fileVaultFixtureOutput); err != nil {
			fatal(err)
		}
	}
	if *baselineEditorDirectory != "" || *baselineBrowserOutput != "" {
		if err := writeBaselineEditors(*revision, items, *baselineEditorDirectory, *baselineBrowserOutput); err != nil {
			fatal(err)
		}
	}
	if *profileBaselineDirectory != "" || *profileBaselineBrowser != "" {
		if err := writeProfileBaselineEditors(*revision, items, *profileBaselineDirectory, *profileBaselineBrowser); err != nil {
			fatal(err)
		}
	}
	if *builderCatalogueOutput != "" {
		if err := writeBuilderCatalogue(*revision, items, *builderCatalogueOutput); err != nil {
			fatal(err)
		}
	}
	accessRightBits, err := collectAccessRightBits(checkout.inputs)
	if err != nil {
		fatal(err)
	}
	content, err := render(*revision, items, accessRightBits)
	if err != nil {
		fatal(err)
	}
	// #nosec G306 -- generated Go source must use ordinary repository file permissions.
	if err := os.WriteFile(*output, content, 0o644); err != nil {
		fatal(fmt.Errorf("write generated output: %w", err))
	}
	if *sysextEditorOutput != "" {
		descriptor, err := renderSystemExtensionsEditor(*revision, items)
		if err != nil {
			fatal(err)
		}
		// #nosec G306 -- generated Go source uses ordinary repository permissions.
		if err := os.WriteFile(*sysextEditorOutput, descriptor, 0o644); err != nil {
			fatal(fmt.Errorf("write generated system-extensions editor output: %w", err))
		}
	}
	if *sysextFixtureOutput != "" {
		fixture, err := renderSystemExtensionsEditorFixture(*revision, items)
		if err != nil {
			fatal(err)
		}
		// #nosec G306 -- generated browser fixtures use ordinary repository permissions.
		if err := os.WriteFile(*sysextFixtureOutput, fixture, 0o644); err != nil {
			fatal(fmt.Errorf("write generated system-extensions fixture: %w", err))
		}
	}
	if *editorOutput != "" {
		editor, err := renderPPPCEditor(*revision, items)
		if err != nil {
			fatal(err)
		}
		// #nosec G306 -- generated Go source must use ordinary repository file permissions.
		if err := os.WriteFile(*editorOutput, editor, 0o644); err != nil {
			fatal(fmt.Errorf("write generated PPPC editor output: %w", err))
		}
	}
	if *editorFixtureOutput != "" {
		fixture, err := renderPPPCEditorFixture(*revision, items)
		if err != nil {
			fatal(err)
		}
		// #nosec G306 -- generated test fixtures use ordinary repository permissions.
		if err := os.WriteFile(*editorFixtureOutput, fixture, 0o644); err != nil {
			fatal(fmt.Errorf("write generated PPPC fixture: %w", err))
		}
	}
}

type schemaCheckout struct {
	root   string
	inputs map[string][]byte
}

const schemaStagePattern = "brewmdm-device-management-"

func schemaSource(source, revision string) (*schemaCheckout, func(), error) {
	if source != "" {
		checkout, err := loadSchemaCheckout(source, revision, false)
		return checkout, func() {}, err
	}
	// The revision is also a directory name, so only accept a full commit hash.
	if _, err := hex.DecodeString(revision); err != nil || len(revision) != 40 || revision != strings.ToLower(revision) {
		return nil, nil, errors.New("required Apple schema revision must be a full lowercase commit hash")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return temporarySchemaCheckout(revision)
	}
	return cachedSchemaSource(filepath.Join(cache, "brewmdm", "apple-device-management"), revision, os.MkdirTemp)
}

func cachedSchemaSource(parent, revision string, mkdirTemp func(string, string) (string, error)) (*schemaCheckout, func(), error) {
	path := filepath.Join(parent, revision)
	if checkout, err := loadCachedSchema(path, revision); checkout != nil || err != nil {
		return checkout, func() {}, err
	}
	var directory string
	stageErr := os.MkdirAll(parent, 0o700)
	if stageErr == nil {
		directory, stageErr = mkdirTemp(parent, schemaStagePattern)
	}
	if stageErr != nil {
		// An unwritable parent permits the old temporary clone only on a confirmed miss.
		if checkout, err := loadCachedSchema(path, revision); checkout != nil || err != nil {
			return checkout, func() {}, err
		}
		return temporarySchemaCheckout(revision)
	}
	defer func() { _ = os.RemoveAll(directory) }()
	if err := cloneSchemaCheckout(directory, revision); err != nil {
		return nil, nil, err
	}
	checkout, err := loadSchemaCheckout(directory, revision, true)
	if err != nil {
		return nil, nil, err
	}
	// A concurrent publisher moves a complete, non-empty checkout into place.
	// Rename cannot replace it; verify it rather than trusting or removing it.
	if err := os.Rename(directory, path); err != nil {
		if winner, verifyErr := loadCachedSchema(path, revision); winner != nil || verifyErr != nil {
			return winner, func() {}, verifyErr
		}
		return nil, nil, fmt.Errorf("publish Apple schema cache %q: %w", path, err)
	}
	checkout.root = path
	return checkout, func() {}, nil
}

func loadCachedSchema(path, revision string) (*schemaCheckout, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect Apple schema cache %q: %w", path, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("invalid Apple schema cache %q: not a directory", path)
	}
	checkout, err := loadSchemaCheckout(path, revision, true)
	if err != nil {
		return nil, fmt.Errorf("invalid Apple schema cache %q: %w", path, err)
	}
	return checkout, nil
}

func loadSchemaCheckout(root, revision string, requireRoot bool) (*schemaCheckout, error) {
	if err := verifySchemaCheckout(root, revision, requireRoot); err != nil {
		return nil, err
	}
	inputs, err := readSchemaInputs(root)
	if err != nil {
		return nil, err
	}
	if err := verifySchemaInputs(root, revision, inputs); err != nil {
		return nil, err
	}
	// Parse the verified snapshot, not a second read of the checkout.
	return &schemaCheckout{root: root, inputs: inputs}, nil
}

func verifySchemaCheckout(source, revision string, requireRoot bool) error {
	command := exec.Command("git", "-C", source, "rev-parse", "--show-prefix", "HEAD") // #nosec G204 -- source is a direct git argument and never evaluated by a shell.
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("resolve local Apple schema revision: %w: %s", err, output)
	}
	prefix, head, _ := strings.Cut(string(output), "\n")
	if requireRoot && prefix != "" {
		return errors.New("local Apple schema cache must be a checkout root")
	}
	resolved := strings.TrimSpace(head)
	if resolved != revision {
		return fmt.Errorf("local Apple schema revision %s does not match required revision %s", resolved, revision)
	}
	command = exec.Command("git", "--no-optional-locks", "-C", source, "status", "--porcelain", "--untracked-files=all") // #nosec G204 -- source is a direct git argument and never evaluated by a shell.
	output, err = command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("inspect local Apple schema checkout: %w: %s", err, output)
	}
	if len(output) != 0 {
		return errors.New("local Apple schema checkout must be clean")
	}
	return nil
}

func temporarySchemaCheckout(revision string) (*schemaCheckout, func(), error) {
	directory, err := os.MkdirTemp("", schemaStagePattern)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(directory) }
	if err := cloneSchemaCheckout(directory, revision); err != nil {
		cleanup()
		return nil, nil, err
	}
	checkout, err := loadSchemaCheckout(directory, revision, true)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return checkout, cleanup, nil
}

func cloneSchemaCheckout(directory, revision string) error {
	// #nosec G204 -- arguments are passed directly to git without a shell and the source URL is fixed.
	command := exec.Command("git", "clone", "--depth", "1", "https://github.com/apple/device-management.git", directory)
	if output, cloneErr := command.CombinedOutput(); cloneErr != nil {
		return fmt.Errorf("clone Apple schema: %w: %s", cloneErr, output)
	}
	// #nosec G204 -- revision is a single git argument and never evaluated by a shell.
	command = exec.Command("git", "-C", directory, "fetch", "--depth", "1", "origin", revision)
	if output, fetchErr := command.CombinedOutput(); fetchErr != nil {
		return fmt.Errorf("fetch Apple schema revision: %w: %s", fetchErr, output)
	}
	// #nosec G204 -- revision is a single git argument and never evaluated by a shell.
	command = exec.Command("git", "-C", directory, "checkout", "--detach", revision)
	if output, checkoutErr := command.CombinedOutput(); checkoutErr != nil {
		return fmt.Errorf("checkout Apple schema revision: %w: %s", checkoutErr, output)
	}
	return nil
}

func readSchemaInputs(root string) (map[string][]byte, error) {
	checkout, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = checkout.Close() }()
	inputs := make(map[string][]byte)
	for _, current := range families {
		err := fs.WalkDir(checkout.FS(), current.directory, func(path string, entry fs.DirEntry, walkErr error) error {
			if path == current.directory && errors.Is(walkErr, os.ErrNotExist) {
				return nil // The tree comparison detects any pinned files missing here.
			}
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
				return nil
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("schema input %s is not a regular file", path)
			}
			data, err := checkout.ReadFile(filepath.FromSlash(path))
			if err != nil {
				return err
			}
			inputs[path] = data
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return inputs, nil
}

func verifySchemaInputs(root, revision string, inputs map[string][]byte) error {
	args := []string{"--no-replace-objects", "-C", root, "ls-tree", "-r", "-z", revision, "--"}
	for _, current := range families {
		args = append(args, current.directory)
	}
	tree, err := exec.Command("git", args...).Output() // #nosec G204 -- direct Git arguments, with a verified revision and fixed family paths.
	if err != nil {
		return fmt.Errorf("list pinned schema tree: %w", err)
	}
	type blob struct{ path, oid string }
	var pinned []blob
	var requests strings.Builder
	seen := make(map[string]bool)
	for record := range strings.SplitSeq(string(tree), "\x00") {
		if record == "" {
			continue
		}
		header, path, ok := strings.Cut(record, "\t")
		if !ok {
			return errors.New("invalid pinned schema tree record")
		}
		if !strings.HasSuffix(path, ".yaml") {
			continue
		}
		fields := strings.Fields(header)
		if len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
			return fmt.Errorf("pinned schema input %s is not a regular blob", path)
		}
		if _, exists := inputs[path]; !exists {
			return fmt.Errorf("missing pinned schema input %s", path)
		}
		seen[path] = true
		pinned = append(pinned, blob{path: path, oid: fields[2]})
		requests.WriteString(fields[2] + "\n")
	}
	for path := range inputs {
		if !seen[path] {
			return fmt.Errorf("schema input %s is not in the pinned tree", path)
		}
	}
	command := exec.Command("git", "--no-replace-objects", "-C", root, "cat-file", "--batch") // #nosec G204 -- reads object IDs returned by ls-tree, without a shell.
	command.Stdin = strings.NewReader(requests.String())
	data, err := command.Output()
	if err != nil {
		return fmt.Errorf("read pinned schema blobs: %w", err)
	}
	stream := bytes.NewBuffer(data)
	for _, ref := range pinned {
		header, err := stream.ReadString('\n')
		expected := inputs[ref.path]
		if err != nil || header != fmt.Sprintf("%s blob %d\n", ref.oid, len(expected)) || !bytes.Equal(stream.Next(len(expected)), expected) {
			return fmt.Errorf("schema input %s differs from the pinned blob", ref.path)
		}
		if separator, err := stream.ReadByte(); err != nil || separator != '\n' {
			return fmt.Errorf("invalid pinned blob framing for %s", ref.path)
		}
	}
	if stream.Len() != 0 {
		return errors.New("unexpected data after pinned schema blobs")
	}
	return nil
}

func collect(inputs map[string][]byte) ([]item, error) {
	var items []item
	for _, current := range families {
		var files []string
		for path := range inputs {
			if strings.HasPrefix(path, current.directory+"/") {
				files = append(files, path)
			}
		}
		sort.Strings(files)
		for _, path := range files {
			parsed, err := parse(path, inputs[path])
			if err != nil {
				return nil, err
			}
			name := artifactName(parsed, filepath.Base(path))
			keys := mapping(parsed, "payloadkeys")
			// Apple explicitly excludes these beta features from public 27.3.
			// Filter the source sequence before producing either wire types or metadata.
			if name == "com.apple.configuration.siri.settings" && keys != nil {
				keys.Content = slices.DeleteFunc(keys.Content, func(field *yaml.Node) bool {
					key := scalar(mapping(field, "key"))
					return key == "AllowAutomaticNotes" || key == "AllowLiveRewind"
				})
			}
			responseKeys := mapping(parsed, "responsekeys")
			payloadSupport := supportFor(mapping(parsed, "payload"))
			items = append(items, item{family: current, name: name, support: payloadSupport, keys: keys, responseKeys: responseKeys,
				title: scalar(mapping(parsed, "title")), content: scalar(mapping(parsed, "description")), class: payloadClass(current, ".", filepath.FromSlash(path)), source: strings.TrimSuffix(filepath.Base(path), ".yaml")})
			start := len(items)
			items = append(items, collectKeys(current, name, "", keys, payloadSupport, map[*yaml.Node]bool{})...)
			items = append(items, collectKeys(current, name, "response", responseKeys, payloadSupport, map[*yaml.Node]bool{})...)
			for index := start; index < len(items); index++ {
				items[index].source = items[start-1].source
			}
		}
	}
	return items, nil
}

var accessRightDescriptionNames = map[string]string{
	"allow inspection of installed configuration profiles":                  "AllowInspection",
	"allow installation and removal of configuration profiles":              "AllowInstallationRemoval",
	"allow device lock and passcode removal":                                "AllowPasscodeRemovalAndLock",
	"allow device erase":                                                    "AllowDeviceErase",
	"allow query of device information (device capacity, serial number)":    "AllowQueryDeviceInformation",
	"allow query of network information (phone/sim numbers, mac addresses)": "AllowQueryNetworkInformation",
	"allow inspection of installed provisioning profiles":                   "AllowProvisioningInspection",
	"allow installation and removal of provisioning profiles":               "AllowProvisioningInstallationRemoval",
	"allow inspection of installed applications":                            "AllowQueryApplications",
	"allow restriction-related queries":                                     "AllowQueryRestrictions",
	"allow security-related queries":                                        "AllowQuerySecurity",
	"allow manipulation of settings":                                        "AllowSettings",
	"allow app management":                                                  "AllowAppInstallation",
}

var accessRightAliases = map[string]string{
	"DeviceLockAndRemovePasscode": "AllowPasscodeRemovalAndLock",
	"QueryInstalledApps":          "AllowQueryApplications",
}

// collectAccessRightBits reads the numeric AccessRights definitions from
// Apple's profile prose. The names are derived from the stable descriptions,
// while the values always come from the pinned source document.
const accessRightsSchema = "mdm/profiles/com.apple.mdm.yaml"

func collectAccessRightBits(inputs map[string][]byte) (map[string]int64, error) {
	data, ok := inputs[accessRightsSchema]
	if !ok {
		return nil, fmt.Errorf("read Apple AccessRights definition: missing %s", accessRightsSchema)
	}
	document, err := parse(accessRightsSchema, data)
	if err != nil {
		return nil, fmt.Errorf("read Apple AccessRights definition: %w", err)
	}
	keys := resolve(mapping(document, "payloadkeys"))
	if keys == nil || keys.Kind != yaml.SequenceNode {
		return nil, errors.New("the Apple MDM profile has no payload keys")
	}
	var content string
	for _, key := range keys.Content {
		if scalar(mapping(key, "key")) != "AccessRights" {
			continue
		}
		content = scalar(mapping(key, "content"))
		break
	}
	if content == "" {
		return nil, errors.New("the Apple MDM profile has no AccessRights content")
	}

	bits := make(map[string]int64, len(accessRightDescriptionNames))
	values := make(map[int64]string, len(accessRightDescriptionNames))
	for lineNumber, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "-") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("the Apple AccessRights definition line %d is malformed: %q", lineNumber+1, line)
		}
		rawBit := strings.TrimSpace(parts[0])
		if len(rawBit) < 3 || rawBit[0] != '`' || rawBit[len(rawBit)-1] != '`' {
			return nil, fmt.Errorf("the Apple AccessRights definition line %d has no backtick numeric flag: %q", lineNumber+1, line)
		}
		bit, err := strconv.ParseInt(strings.Trim(rawBit, "`"), 10, 64)
		if err != nil || bit <= 0 || bit&(bit-1) != 0 {
			return nil, fmt.Errorf("the Apple AccessRights definition line %d has invalid bit %q", lineNumber+1, rawBit)
		}
		description := strings.TrimSpace(strings.TrimSuffix(parts[1], "."))
		description = strings.ToLower(strings.Join(strings.Fields(description), " "))
		name, ok := accessRightDescriptionNames[description]
		if !ok {
			return nil, fmt.Errorf("the Apple AccessRights definition line %d has unknown right description %q", lineNumber+1, description)
		}
		if previous, ok := bits[name]; ok {
			return nil, fmt.Errorf("the Apple AccessRights definition repeats %s with %d and %d", name, previous, bit)
		}
		if previous, ok := values[bit]; ok {
			return nil, fmt.Errorf("the Apple AccessRights definition assigns bit %d to both %s and %s", bit, previous, name)
		}
		bits[name] = bit
		values[bit] = name
	}
	if len(bits) != len(accessRightDescriptionNames) {
		missing := make([]string, 0, len(accessRightDescriptionNames)-len(bits))
		for description, name := range accessRightDescriptionNames {
			if _, ok := bits[name]; !ok {
				missing = append(missing, description)
			}
		}
		sort.Strings(missing)
		return nil, fmt.Errorf("the Apple AccessRights definition is incomplete; missing %s", strings.Join(missing, "; "))
	}
	return bits, nil
}

func parse(path string, data []byte) (*yaml.Node, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(document.Content) != 1 {
		return nil, fmt.Errorf("parse %s: expected one document", path)
	}
	return document.Content[0], nil
}

func artifactName(document *yaml.Node, file string) string {
	payload := mapping(document, "payload")
	for _, key := range []string{"requesttype", "messagetype", "payloadtype", "declarationtype", "statusitemtype"} {
		if value := scalar(mapping(payload, key)); value != "" {
			return value
		}
	}
	return strings.TrimSuffix(file, ".yaml")
}

func collectKeys(current family, name, prefix string, node *yaml.Node, parent []support, ancestors map[*yaml.Node]bool) []item {
	var segments []string
	if prefix != "" {
		// The only prefix is the synthetic "response" container, one segment.
		segments = []string{prefix}
	}
	return collectKeySegments(current, name, segments, node, parent, ancestors)
}

func collectKeySegments(current family, name string, prefix []string, node *yaml.Node, parent []support, ancestors map[*yaml.Node]bool) []item {
	node = resolve(node)
	if node == nil || node.Kind != yaml.SequenceNode || ancestors[node] {
		return nil
	}
	ancestors[node] = true
	defer delete(ancestors, node)
	var result []item
	for _, child := range node.Content {
		key := scalar(mapping(child, "key"))
		if key == "" {
			continue
		}
		segments := append(make([]string, 0, len(prefix)+1), prefix...)
		if len(prefix) == 0 && current.name == "status-item" {
			// Apple nests a status item's dotted name on the wire
			// ({"device":{"identifier":{"serial-number":...}}}), so its
			// top-level key is several wire keys. Every other key is one.
			segments = append(segments, strings.Split(key, ".")...)
		} else {
			segments = append(segments, key)
		}
		path := strings.Join(segments, ".")
		support := mergeSupport(parent, supportFor(child))
		result = append(result, item{
			family: current, name: name, path: path, segments: segments, support: support,
			wireName: key, valueType: scalar(mapping(child, "type")), presence: scalar(mapping(child, "presence")),
			defaultValue: scalar(mapping(child, "default")), rangeList: stringsFor(mapping(child, "rangelist")),
			content: scalar(mapping(child, "content")), arrayItem: scalar(mapping(child, "subkeytype")),
			title: scalar(mapping(child, "title")), minimum: scalar(mapping(mapping(child, "range"), "min")), maximum: scalar(mapping(mapping(child, "range"), "max")),
			assetTypes: stringsFor(mapping(child, "assettypes")), assetContentTypes: stringsFor(mapping(child, "asset-content-types")),
			subkeys: resolve(mapping(child, "subkeys")),
		})
		result = append(result, collectKeySegments(current, name, segments, mapping(child, "subkeys"), support, ancestors)...)
	}
	return result
}

// segmentsLiteral renders the wire-key segment list of one generated item.
func segmentsLiteral(segments []string) string {
	if len(segments) == 0 {
		return "nil"
	}
	quoted := make([]string, len(segments))
	for index, segment := range segments {
		quoted[index] = strconv.Quote(segment)
	}
	return "[]string{" + strings.Join(quoted, ", ") + "}"
}

func mergeSupport(parent, overrides []support) []support {
	result := append([]support(nil), parent...)
	for _, override := range overrides {
		index := -1
		for candidate := range result {
			if result[candidate].os == override.os {
				index = candidate
				break
			}
		}
		if index == -1 {
			result = append(result, override)
			continue
		}
		base := result[index]
		if override.introduced != "" {
			base.introduced = override.introduced
		}
		if override.deprecated != "" {
			base.deprecated = override.deprecated
		}
		if override.removed != "" {
			base.removed = override.removed
		}
		if override.deviceChannel != nil {
			base.deviceChannel = override.deviceChannel
		}
		if override.userChannel != nil {
			base.userChannel = override.userChannel
		}
		if override.supervised != nil {
			base.supervised = override.supervised
		}
		if override.requiresADE != nil {
			base.requiresADE = override.requiresADE
		}
		if override.sharedIPadMode != "" {
			base.sharedIPadMode = override.sharedIPadMode
		}
		if override.sharedIPadDeviceChannel != nil {
			base.sharedIPadDeviceChannel = override.sharedIPadDeviceChannel
		}
		if override.sharedIPadUserChannel != nil {
			base.sharedIPadUserChannel = override.sharedIPadUserChannel
		}
		if override.sharedIPadAllowedScopes != nil {
			base.sharedIPadAllowedScopes = override.sharedIPadAllowedScopes
		}
		if override.userEnrollment != "" {
			base.userEnrollment = override.userEnrollment
		}
		if override.allowedEnrollments != nil {
			base.allowedEnrollments = override.allowedEnrollments
		}
		if override.allowedScopes != nil {
			base.allowedScopes = override.allowedScopes
		}
		result[index] = base
	}
	return result
}

func supportFor(node *yaml.Node) []support {
	platforms := mapping(node, "supportedOS")
	if platforms == nil {
		return nil
	}
	var result []support
	for index := 0; index+1 < len(platforms.Content); index += 2 {
		name, value := platforms.Content[index].Value, resolve(platforms.Content[index+1])
		result = append(result, support{
			os: name, introduced: scalar(mapping(value, "introduced")), deprecated: scalar(mapping(value, "deprecated")), removed: scalar(mapping(value, "removed")),
			deviceChannel: boolean(mapping(value, "devicechannel")), userChannel: boolean(mapping(value, "userchannel")),
			userEnrollment: scalar(mapping(mapping(value, "userenrollment"), "mode")),
			accessRight:    scalar(mapping(value, "accessrights")),
			supervised:     boolean(mapping(value, "supervised")), requiresADE: boolean(mapping(value, "requiresdep")),
			multiple:                boolean(mapping(value, "multiple")),
			sharedIPadMode:          scalar(mapping(mapping(value, "sharedipad"), "mode")),
			sharedIPadDeviceChannel: boolean(mapping(mapping(value, "sharedipad"), "devicechannel")),
			sharedIPadUserChannel:   boolean(mapping(mapping(value, "sharedipad"), "userchannel")),
			sharedIPadAllowedScopes: stringsFor(mapping(mapping(value, "sharedipad"), "allowed-scopes")),
			allowedEnrollments:      stringsFor(mapping(value, "allowed-enrollments")), allowedScopes: stringsFor(mapping(value, "allowed-scopes")),
		})
	}
	return result
}

func mapping(node *yaml.Node, key string) *yaml.Node {
	node = resolve(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return resolve(node.Content[index+1])
		}
	}
	return nil
}

func resolve(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

func scalar(node *yaml.Node) string {
	node = resolve(node)
	if node == nil {
		return ""
	}
	return node.Value
}
func boolean(node *yaml.Node) *bool {
	value := scalar(node)
	if value == "" {
		return nil
	}
	parsed, err := strconvBool(value)
	if err != nil {
		return nil
	}
	return &parsed
}
func strconvBool(value string) (bool, error) {
	if value == "true" {
		return true, nil
	}
	if value == "false" {
		return false, nil
	}
	return false, errors.New("not bool")
}
func stringsFor(node *yaml.Node) []string {
	node = resolve(node)
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	values := make([]string, 0, len(node.Content))
	for _, value := range node.Content {
		values = append(values, scalar(value))
	}
	return values
}

func render(revision string, items []item, accessRightBits map[string]int64) ([]byte, error) {
	if err := validateAccessRightReferences(items, accessRightBits); err != nil {
		return nil, err
	}
	var output bytes.Buffer
	fmt.Fprintln(&output, "// Code generated by tools/mdmschemagen. DO NOT EDIT.")
	fmt.Fprintln(&output, "package schema")
	fmt.Fprintln(&output)
	fmt.Fprintf(&output, "const AppleDeviceManagementRevision = %q\n\n", revision)
	fmt.Fprintln(&output, "var AppleAccessRightBits = map[string]int64{")
	accessRightNames := make([]string, 0, len(accessRightBits))
	for name := range accessRightBits {
		accessRightNames = append(accessRightNames, name)
	}
	sort.Strings(accessRightNames)
	for _, name := range accessRightNames {
		fmt.Fprintf(&output, "\t%q: %d,\n", name, accessRightBits[name])
	}
	fmt.Fprintln(&output, "}")
	fmt.Fprintln(&output)
	counts := map[string]int{}
	for _, current := range families {
		for _, candidate := range items {
			if candidate.family.name == current.name && candidate.path == "" {
				counts[current.name]++
			}
		}
	}
	// The type definitions are generated separately from legality metadata so that
	// consumers get concrete payload structures as well as validation rules.
	definitions := generatedDefinitions(items)
	seenTypes := map[string]bool{}
	for _, definition := range definitions {
		if seenTypes[definition.name] {
			continue
		}
		seenTypes[definition.name] = true
		fmt.Fprintf(&output, "type %s struct {\n", definition.name)
		for _, field := range definition.fields {
			typeName := field.typeName
			if field.optional && !strings.HasPrefix(typeName, "[]") && !strings.HasPrefix(typeName, "map[") {
				typeName = "*" + typeName
			}
			tag := field.wireName
			if field.optional {
				tag += ",omitempty"
			}
			fmt.Fprintf(&output, "\t%s %s `json:%q`\n", field.name, typeName, tag)
		}
		fmt.Fprintln(&output, "}")
		fmt.Fprintln(&output)
	}
	for _, row := range items {
		if row.family.name == "status-item" && row.path == "device.power.battery-ship-mode" {
			fmt.Fprintf(&output, "var batteryShipModeStates = %s\n", stringsLiteral(row.rangeList))
		}
	}
	fmt.Fprintln(&output, "\nvar FamilyCounts = map[Family]int{")
	for _, current := range families {
		fmt.Fprintf(&output, "\t%s: %d,\n", current.constant, counts[current.name])
	}
	fmt.Fprintln(&output, "}\n\nvar Items = []Item{")
	if err := renderSupportItems(&output, items); err != nil {
		return nil, err
	}
	fmt.Fprintln(&output, "}")
	if err := renderAssetKeyMetadata(&output, items); err != nil {
		return nil, err
	}
	formatted, err := format.Source(output.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format generated output: %w", err)
	}
	return formatted, nil
}

func renderSupportItems(output *bytes.Buffer, items []item) error {
	for _, current := range items {
		if current.path != "" && len(current.segments) == 0 {
			return fmt.Errorf("generated item %s/%s path %q has no wire-key segments", current.family.name, current.name, current.path)
		}
		if strings.Join(current.segments, ".") != current.path {
			return fmt.Errorf("generated item %s/%s path %q disagrees with its wire-key segments %q", current.family.name, current.name, current.path, current.segments)
		}
		fmt.Fprintf(output, "\t{Family: %s, Name: %q, Schema: %q, Path: %q, Segments: %s, Support: []Support{", current.family.constant, current.name, current.source, current.path, segmentsLiteral(current.segments))
		for _, rule := range current.support {
			literal := supportLiteral(rule)
			if current.path == "" && rule.multiple != nil {
				literal = strings.TrimSuffix(literal, "},") + ", Multiple: " + boolLiteral(rule.multiple) + "},"
			}
			output.WriteString(literal)
		}
		fmt.Fprintln(output, "}},")
	}
	return nil
}

const pppcPayloadType = "com.apple.TCC.configuration-profile-policy"

func pppcEditorFields(items []item) ([]item, error) {
	fields := make([]item, 0)
	for _, candidate := range items {
		if candidate.family.name == "profile" && candidate.name == pppcPayloadType && candidate.path != "" {
			var applicable bool
			candidate, applicable = specializePPPCEditorField(candidate)
			if !applicable {
				continue
			}
			fields = append(fields, candidate)
		}
	}
	if len(fields) == 0 {
		return nil, errors.New("PPPC editor descriptor requires the pinned payload keys")
	}
	sort.Slice(fields, func(left, right int) bool { return fields[left].path < fields[right].path })
	return fields, nil
}

// Apple's shared IdentityDict anchor includes service-specific restrictions in
// prose. Apply those restrictions after expansion, without changing the shared
// schema used to generate the raw payload types and legality metadata.
func specializePPPCEditorField(field item) (item, bool) {
	parts := strings.Split(field.path, ".")
	if len(parts) != 4 || parts[0] != "Services" || parts[2] != "IdentityDict" {
		return field, true
	}
	service := parts[1]
	switch field.wireName {
	case "AEReceiverIdentifier", "AEReceiverIdentifierType", "AEReceiverCodeRequirement":
		if service != "AppleEvents" {
			return field, false
		}
		field.presence = "required"
	case "Authorization":
		standardUser := service == "ListenEvent" || service == "ScreenCapture"
		denyOnly := service == "Camera" || service == "Microphone" || standardUser
		allowed := make([]string, 0, len(field.rangeList))
		for _, value := range field.rangeList {
			if value == "AllowStandardUserToSetSystemService" && !standardUser || value == "Allow" && denyOnly {
				continue
			}
			allowed = append(allowed, value)
		}
		field.rangeList = allowed
	}
	return field, true
}

func renderPPPCEditorFixture(revision string, items []item) ([]byte, error) {
	fields, err := pppcEditorFields(items)
	if err != nil {
		return nil, err
	}
	rows := editorFixtureRows(fields)
	result, err := json.MarshalIndent(map[string]any{"appleRevision": revision, "payloadType": pppcPayloadType, "fields": rows}, "", "  ")
	return append(result, '\n'), err
}

func renderPPPCEditor(revision string, items []item) ([]byte, error) {
	fields, err := pppcEditorFields(items)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	fmt.Fprintln(&output, "// Code generated by tools/mdmschemagen. DO NOT EDIT.")
	fmt.Fprintln(&output, "package schema")
	fmt.Fprintln(&output)
	fmt.Fprintln(&output, "type PPPCEditorDescriptorField struct {")
	fmt.Fprintln(&output, "\tPath string `json:\"path\"`")
	fmt.Fprintln(&output, "\tWireKey string `json:\"wireKey\"`")
	fmt.Fprintln(&output, "\tTitle string `json:\"title\"`")
	fmt.Fprintln(&output, "\tHelp string `json:\"help\"`")
	fmt.Fprintln(&output, "\tValueType string `json:\"valueType\"`")
	fmt.Fprintln(&output, "\tRequired bool `json:\"required\"`")
	fmt.Fprintln(&output, "\tDefault string `json:\"default,omitempty\"`")
	fmt.Fprintln(&output, "\tRange []string `json:\"range,omitempty\"`")
	fmt.Fprintln(&output, "\tArrayItem string `json:\"arrayItem,omitempty\"`")
	fmt.Fprintln(&output, "\tSupport []Support `json:\"support\"`")
	fmt.Fprintln(&output, "}")
	fmt.Fprintln(&output)
	fmt.Fprintln(&output, "type PPPCEditorDescriptor struct {")
	fmt.Fprintln(&output, "\tAppleRevision string `json:\"appleRevision\"`")
	fmt.Fprintln(&output, "\tPayloadType string `json:\"payloadType\"`")
	fmt.Fprintln(&output, "\tFields []PPPCEditorDescriptorField `json:\"fields\"`")
	fmt.Fprintln(&output, "}")
	fmt.Fprintln(&output)
	fmt.Fprintf(&output, "var GeneratedPPPCEditorDescriptor = PPPCEditorDescriptor{AppleRevision: %q, PayloadType: %q, Fields: []PPPCEditorDescriptorField{\n", revision, pppcPayloadType)
	for _, field := range fields {
		fmt.Fprintf(&output, "\t{Path: %q, WireKey: %q, Title: %q, Help: %q, ValueType: %q, Required: %t, Default: %q, Range: %s, ArrayItem: %q, Support: []Support{", field.path, field.wireName, field.wireName, field.content, normaliseEditorType(field.valueType), field.presence == "required", field.defaultValue, stringsLiteral(field.rangeList), field.arrayItem)
		for _, rule := range field.support {
			output.WriteString(supportLiteral(rule))
		}
		fmt.Fprintln(&output, "}},")
	}
	fmt.Fprintln(&output, "}}")
	formatted, err := format.Source(output.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format generated PPPC editor output: %w", err)
	}
	return formatted, nil
}

const systemExtensionsPayloadType = "com.apple.system-extension-policy"

// This is a dedicated named editor slice, not an arbitrary-payload builder.
// Keep Apple's structural ANY/item segments: consumers need the nesting as
// well as the leaf metadata to map editable dictionaries and arrays.
func systemExtensionsEditorFields(items []item) ([]item, error) {
	var fields []item
	for _, candidate := range items {
		if candidate.family.name == "profile" && candidate.name == systemExtensionsPayloadType && candidate.path != "" {
			fields = append(fields, candidate)
		}
	}
	if len(fields) == 0 {
		return nil, errors.New("system-extensions editor descriptor requires the pinned payload keys")
	}
	// The pinned schema expresses this enum in the dictionary's prose rather
	// than a leaf rangelist. As with PPPC prose-only restrictions, derive it
	// from that source text; never maintain a handwritten enum here.
	var typeHelp string
	for _, field := range fields {
		if field.path == "AllowedSystemExtensionTypes" {
			typeHelp = field.content
		}
	}
	for index := range fields {
		field := &fields[index]
		if strings.HasPrefix(field.path, "AllowedSystemExtensionTypes.ANY.") && field.valueType == "<string>" && len(field.rangeList) == 0 {
			_, tail, found := strings.Cut(typeHelp, "The allowed extension types are ")
			sentence, _, ended := strings.Cut(tail, ".")
			if !found || !ended {
				return nil, errors.New("system-extensions type enum requires the pinned allowed-types prose or rangelist")
			}
			parts := strings.Split(sentence, "`")
			for position := 1; position < len(parts); position += 2 {
				if parts[position] != "" {
					field.rangeList = append(field.rangeList, parts[position])
				}
			}
			if len(field.rangeList) == 0 {
				return nil, errors.New("system-extensions allowed-types prose has no enum values")
			}
		}
	}
	sort.Slice(fields, func(left, right int) bool { return fields[left].path < fields[right].path })
	return fields, nil
}

func renderSystemExtensionsEditorFixture(revision string, items []item) ([]byte, error) {
	fields, err := systemExtensionsEditorFields(items)
	if err != nil {
		return nil, err
	}
	rows := editorFixtureRows(fields)
	result, err := json.MarshalIndent(map[string]any{"appleRevision": revision, "payloadType": systemExtensionsPayloadType, "fields": rows}, "", "  ")
	return append(result, '\n'), err
}

func editorFixtureRows(fields []item) []map[string]any {
	rows := make([]map[string]any, 0, len(fields))
	for _, field := range fields {
		rules := editorSupport(field.support)
		row := map[string]any{"path": field.path, "wireKey": field.wireName, "title": field.wireName, "help": field.content, "valueType": normaliseEditorType(field.valueType), "required": field.presence == "required", "support": rules}
		if field.defaultValue != "" {
			row["default"] = field.defaultValue
		}
		if len(field.rangeList) > 0 {
			row["range"] = field.rangeList
		}
		if field.arrayItem != "" {
			row["arrayItem"] = field.arrayItem
		}
		rows = append(rows, row)
	}
	return rows
}

func renderSystemExtensionsEditor(revision string, items []item) ([]byte, error) {
	fields, err := systemExtensionsEditorFields(items)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	fmt.Fprintln(&output, "// Code generated by tools/mdmschemagen. DO NOT EDIT.")
	fmt.Fprintln(&output, "package schema")
	fmt.Fprintln(&output, "type SystemExtensionsEditorDescriptorField struct {")
	fmt.Fprintln(&output, "\tPath string `json:\"path\"`")
	fmt.Fprintln(&output, "\tWireKey string `json:\"wireKey\"`")
	fmt.Fprintln(&output, "\tTitle string `json:\"title\"`")
	fmt.Fprintln(&output, "\tHelp string `json:\"help\"`")
	fmt.Fprintln(&output, "\tValueType string `json:\"valueType\"`")
	fmt.Fprintln(&output, "\tRequired bool `json:\"required\"`")
	fmt.Fprintln(&output, "\tDefault string `json:\"default,omitempty\"`")
	fmt.Fprintln(&output, "\tRange []string `json:\"range,omitempty\"`")
	fmt.Fprintln(&output, "\tArrayItem string `json:\"arrayItem,omitempty\"`")
	fmt.Fprintln(&output, "\tSupport []Support `json:\"support\"`")
	fmt.Fprintln(&output, "}")
	fmt.Fprintln(&output, "type SystemExtensionsEditorDescriptor struct {")
	fmt.Fprintln(&output, "\tAppleRevision string `json:\"appleRevision\"`")
	fmt.Fprintln(&output, "\tPayloadType string `json:\"payloadType\"`")
	fmt.Fprintln(&output, "\tFields []SystemExtensionsEditorDescriptorField `json:\"fields\"`")
	fmt.Fprintln(&output, "}")
	fmt.Fprintf(&output, "var GeneratedSystemExtensionsEditorDescriptor = SystemExtensionsEditorDescriptor{AppleRevision: %q, PayloadType: %q, Fields: []SystemExtensionsEditorDescriptorField{\n", revision, systemExtensionsPayloadType)
	for _, field := range fields {
		fmt.Fprintf(&output, "\t{Path: %q, WireKey: %q, Title: %q, Help: %q, ValueType: %q, Required: %t, Default: %q, Range: %s, ArrayItem: %q, Support: []Support{", field.path, field.wireName, field.wireName, field.content, normaliseEditorType(field.valueType), field.presence == "required", field.defaultValue, stringsLiteral(field.rangeList), field.arrayItem)
		for _, rule := range field.support {
			output.WriteString(supportLiteral(rule))
		}
		fmt.Fprintln(&output, "}},")
	}
	fmt.Fprintln(&output, "}}")
	formatted, err := format.Source(output.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format generated system-extensions editor output: %w", err)
	}
	return formatted, nil
}

func supportLiteral(rule support) string {
	return fmt.Sprintf("{OS: %q, Introduced: %q, Deprecated: %q, Removed: %q, DeviceChannel: %s, UserChannel: %s, UserEnrollmentMode: %q, AllowedEnrollments: %s, AllowedScopes: %s, AccessRight: %q, Supervised: %s, RequiresADE: %s, SharedIPadMode: %q, SharedIPadDeviceChannel: %s, SharedIPadUserChannel: %s, SharedIPadAllowedScopes: %s},", rule.os, rule.introduced, rule.deprecated, rule.removed, boolLiteral(rule.deviceChannel), boolLiteral(rule.userChannel), rule.userEnrollment, stringsLiteral(rule.allowedEnrollments), stringsLiteral(rule.allowedScopes), rule.accessRight, boolLiteral(rule.supervised), boolLiteral(rule.requiresADE), rule.sharedIPadMode, boolLiteral(rule.sharedIPadDeviceChannel), boolLiteral(rule.sharedIPadUserChannel), stringsLiteral(rule.sharedIPadAllowedScopes))
}

func normaliseEditorType(value string) string {
	return strings.Trim(value, "<>")
}

func validateAccessRightReferences(items []item, accessRightBits map[string]int64) error {
	for _, item := range items {
		for _, support := range item.support {
			right := support.accessRight
			if right == "" || right == "None" || right == "n/a" || right == "Special Case" {
				continue
			}
			if _, ok := accessRightBits[right]; ok {
				continue
			}
			canonical, ok := accessRightAliases[right]
			if ok {
				if _, ok := accessRightBits[canonical]; ok {
					continue
				}
			}
			return fmt.Errorf("generated support item %s/%s/%s references unmapped access right %q", item.family.name, item.name, item.path, right)
		}
	}
	return nil
}

func generatedDefinitions(items []item) []typeDef {
	var definitions []typeDef
	for _, item := range items {
		if item.path != "" {
			continue
		}
		root := item.family.prefix + identifier(item.name)
		definitions = append(definitions, definitionFor(root, item.keys, &definitions, map[*yaml.Node]bool{}))
		if resolve(item.responseKeys) != nil {
			definitions = append(definitions, definitionFor(root+"Response", item.responseKeys, &definitions, map[*yaml.Node]bool{}))
		}
	}
	return definitions
}

func definitionFor(name string, keys *yaml.Node, definitions *[]typeDef, ancestors map[*yaml.Node]bool) typeDef {
	definition := typeDef{name: name}
	keys = resolve(keys)
	if keys == nil || keys.Kind != yaml.SequenceNode || ancestors[keys] {
		return definition
	}
	ancestors[keys] = true
	defer delete(ancestors, keys)
	for _, node := range keys.Content {
		wireName := scalar(mapping(node, "key"))
		if wireName == "" {
			continue
		}
		fieldType := fieldType(name, wireName, scalar(mapping(node, "type")), mapping(node, "subkeys"), definitions, ancestors)
		definition.fields = append(definition.fields, field{name: identifier(wireName), wireName: wireName, typeName: fieldType, optional: scalar(mapping(node, "presence")) == "optional"})
	}
	return definition
}

func fieldType(parent, wireName, sourceType string, subkeys *yaml.Node, definitions *[]typeDef, ancestors map[*yaml.Node]bool) string {
	switch sourceType {
	case "<string>", "<date>":
		return "string"
	case "<integer>":
		return "int64"
	case "<real>":
		return "float64"
	case "<boolean>":
		return "bool"
	case "<data>":
		return "[]byte"
	case "<dictionary>":
		if subkeys = resolve(subkeys); subkeys == nil || ancestors[subkeys] {
			return "map[string]any"
		}
		name := parent + identifier(wireName)
		*definitions = append(*definitions, definitionFor(name, subkeys, definitions, ancestors))
		return name
	case "<array>":
		array := resolve(subkeys)
		if array == nil || array.Kind != yaml.SequenceNode || len(array.Content) == 0 {
			return "[]any"
		}
		item := array.Content[0]
		itemType := scalar(mapping(item, "type"))
		if itemType == "<dictionary>" {
			itemKeys := resolve(mapping(item, "subkeys"))
			if itemKeys == nil || ancestors[itemKeys] {
				return "[]map[string]any"
			}
			name := parent + identifier(wireName) + "Item"
			*definitions = append(*definitions, definitionFor(name, itemKeys, definitions, ancestors))
			return "[]" + name
		}
		return "[]" + fieldType(parent+identifier(wireName), "Item", itemType, mapping(item, "subkeys"), definitions, ancestors)
	default:
		return "any"
	}
}

func identifier(value string) string {
	var result strings.Builder
	upper := true
	for _, character := range value {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			if upper {
				result.WriteRune(unicode.ToUpper(character))
				upper = false
			} else {
				result.WriteRune(character)
			}
		} else {
			upper = true
		}
	}
	if result.Len() == 0 {
		return "Unknown"
	}
	return result.String()
}
func boolLiteral(value *bool) string {
	if value == nil {
		return "nil"
	}
	if *value {
		return "ptr(true)"
	}
	return "ptr(false)"
}
func stringsLiteral(values []string) string {
	if values == nil {
		return "nil"
	}
	return fmt.Sprintf("[]string{%s}", quoteStrings(values))
}
func quoteStrings(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = fmt.Sprintf("%q", value)
	}
	return strings.Join(quoted, ", ")
}
func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
