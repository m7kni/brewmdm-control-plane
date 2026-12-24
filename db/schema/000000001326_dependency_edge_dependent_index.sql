-- Version ceiling admission (#246) starts from the package being installed or
-- upgraded and walks to what it depends on; the existing index serves the other
-- direction.
CREATE INDEX device_homebrew_dependency_edge_current_dependent_idx
    ON device_homebrew_dependency_edge_current (dependent_token, dependent_tap_key);
