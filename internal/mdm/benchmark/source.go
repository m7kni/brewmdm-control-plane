// Package benchmark imports a reviewed macOS security benchmark selection
// into an immutable, versioned set of typed configuration intents and posture
// bindings, and joins that set to existing posture verdicts.
//
// A benchmark is a reviewed map from upstream rule IDs to BrewMDM settings
// and checks. It is not a profile, a script runner or a certification of a
// device. The contract is docs/design/macos-security-benchmark-baselines.md.
//
// The only upstream source is the macOS Security Compliance Project (mSCP),
// pinned to one release commit. Only a closed set of identifiers is taken
// from it (baseline platform and membership, rule IDs, file paths and Git
// blob IDs). No upstream title, description, check or fix body, payload value
// or other text is read, kept or echoed. Those facts are used under the
// project's licence at the pinned commit (CC BY 4.0 except as that licence
// notes); see Attribution.
package benchmark

// FilePin is one upstream file at the pinned commit: its repository path and
// Git blob ID.
type FilePin struct {
	Path string `json:"path"`
	Blob string `json:"blob"`
}

// Licence names the licence the retained facts are used under and the
// licence file at the pinned commit.
type Licence struct {
	ID   string  `json:"id"`
	URL  string  `json:"url"`
	File FilePin `json:"file"`
}

// Source is the upstream release a benchmark revision is drawn from. Source
// links are derived from Repository, Commit and a path, never taken from
// links inside upstream files.
type Source struct {
	Project    string  `json:"project"`
	Repository string  `json:"repository"`
	Release    string  `json:"release"`
	Commit     string  `json:"commit"`
	Baseline   FilePin `json:"baseline"`
	Licence    Licence `json:"licence"`
	// Credits is the file that identifies the project's contributors.
	Credits FilePin `json:"credits"`
}

// PinnedSource pins mSCP 2.0, Release 27.1, and its macOS 27.0 SP 800-53
// Rev. 5 Moderate profile. The other admitted profiles share the same commit,
// licence and credits. The tag is a label; the commit and blobs are identity.
var PinnedSource = Source{
	Project:    "macOS Security Compliance Project",
	Repository: "https://github.com/usnistgov/macos_security",
	Release:    "release_27.1",
	Commit:     "ed2c210123db4fa9a195c0e4b065c7832051d328",
	Baseline: FilePin{
		Path: "src/mscp/data/baselines/macos/800-53r5_moderate_macos_27.0.yaml",
		Blob: "f2cced65b14f103ed7aedc775e10b15a00e89a96",
	},
	Licence: Licence{
		ID:   "CC-BY-4.0",
		URL:  "https://creativecommons.org/licenses/by/4.0/",
		File: FilePin{Path: "LICENSE.md", Blob: "5170c64674bb1e143138e99b8f9af2c97ebb7526"},
	},
	Credits: FilePin{Path: "README.md", Blob: "a2c98f5dba041194804304a530442501ed9edc0b"},
}

// PinnedSourceForBaseline returns the exact approved profile pin, not a path
// or tag supplied by the candidate. Unknown baseline IDs are not admitted.
func PinnedSourceForBaseline(id string) (Source, bool) {
	source := PinnedSource
	switch id {
	case "800-53r5_moderate_macos_27.0":
	case "800-171_macos_27.0":
		source.Baseline = FilePin{
			Path: "src/mscp/data/baselines/macos/800-171_macos_27.0.yaml",
			Blob: "2fb3e09150baccbd561446ab5ab847dda5c61c07",
		}
	case "disa_stig_macos_27.0":
		source.Baseline = FilePin{
			Path: "src/mscp/data/baselines/macos/disa_stig_macos_27.0.yaml",
			Blob: "74775359c91fa9f2a5624db0eadbfcdbf9af65b2",
		}
	default:
		return Source{}, false
	}
	return source, true
}

// Attribution travels inside every canonical revision. It credits the
// project and its contributors, keeps the licence and credits by reference
// (Source), marks the result as BrewMDM's adaptation and claims no
// endorsement.
const Attribution = "Rule identifiers selected from the macOS Security Compliance Project, by its contributors as credited in the pinned README.md, used under CC BY 4.0 except as noted in the pinned LICENSE.md. " +
	"BrewMDM selected the identifiers and wrote every mapping, disposition and reason; this adaptation is not a publication of the project or of NIST and implies no endorsement."
