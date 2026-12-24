package adminapi

import (
	_ "embed" // embed the shared console and API limits.
	"encoding/json"
)

// CataloguePresentationLimits bounds a single item presentation and its JSON write.
type CataloguePresentationLimits struct {
	DescriptionUTF8Bytes int   `json:"descriptionUTF8Bytes"`
	CategoryUTF8Bytes    int   `json:"categoryUTF8Bytes"`
	IconPNGBytes         int   `json:"iconPNGBytes"`
	IconDimensionPixels  int   `json:"iconDimensionPixels"`
	BodyBytes            int64 `json:"bodyBytes"`
}

//go:embed catalogue-presentation-limits.v1.json
var cataloguePresentationLimitsJSON []byte

var cataloguePresentationLimits = func() CataloguePresentationLimits {
	var limits CataloguePresentationLimits
	if err := json.Unmarshal(cataloguePresentationLimitsJSON, &limits); err != nil {
		panic(err)
	}
	return limits
}()

// CataloguePresentationLimitsV1 returns the limits shared with the console.
func CataloguePresentationLimitsV1() CataloguePresentationLimits { return cataloguePresentationLimits }
