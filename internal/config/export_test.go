package config

// RetiredKeys lets the external tests read the retirement list. It is
// unexported so no other package can add a key to what startup looks up.
var RetiredKeys = retiredKeys

// LoadAsLabBuild is Load as the stage evidence build runs it. Load in a test
// binary is the ordinary build, so a capture test opts in by name.
func LoadAsLabBuild(lookup LookupEnv) (Config, error) { return loadForBuild(lookup, true) }

// LoadOperationalAsLabBuild selects the lab variant of the serving loader.
func LoadOperationalAsLabBuild(lookup LookupEnv) (Config, error) {
	return loadProcess(lookup, true, false)
}
