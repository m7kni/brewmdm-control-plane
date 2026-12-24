package schema

// WirePathsEqual reports whether two key paths hold exactly the same wire-key
// segments in the same order. Segments are compared whole, never split on a
// dot, so ["a", "b"] and ["a.b"] differ.
func WirePathsEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// HasWirePath reports whether the generated item sits at exactly the given
// wire-key path.
func (item Item) HasWirePath(wire []string) bool {
	return WirePathsEqual(item.Segments, wire)
}
