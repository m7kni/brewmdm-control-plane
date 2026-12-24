package declarative

import "sort"

type Snapshot struct {
	Activations    []Item
	Configurations []Item
	Assets         []Item
	Management     []Item
}

type Declarations struct {
	Activations    []Item `json:"Activations"`
	Configurations []Item `json:"Configurations"`
	Assets         []Item `json:"Assets"`
	Management     []Item `json:"Management"`
}

type Manifest struct {
	Declarations      Declarations `json:"Declarations"`
	DeclarationsToken string       `json:"DeclarationsToken"`
}

// BuildManifest produces the stable declaration-items response for a single
// immutable snapshot.
func BuildManifest(snapshot Snapshot) Manifest {
	declarations := Declarations{
		Activations:    sortedItems(snapshot.Activations),
		Configurations: sortedItems(snapshot.Configurations),
		Assets:         sortedItems(snapshot.Assets),
		Management:     sortedItems(snapshot.Management),
	}
	items := make([]Item, 0, len(declarations.Activations)+len(declarations.Configurations)+len(declarations.Assets)+len(declarations.Management))
	items = append(items, declarations.Activations...)
	items = append(items, declarations.Configurations...)
	items = append(items, declarations.Assets...)
	items = append(items, declarations.Management...)
	return Manifest{Declarations: declarations, DeclarationsToken: DeclarationsToken(items)}
}

func sortedItems(items []Item) []Item {
	ordered := make([]Item, len(items))
	copy(ordered, items)
	sort.Slice(ordered, func(left, right int) bool {
		if ordered[left].Identifier == ordered[right].Identifier {
			return ordered[left].ServerToken < ordered[right].ServerToken
		}
		return ordered[left].Identifier < ordered[right].Identifier
	})
	return ordered
}
