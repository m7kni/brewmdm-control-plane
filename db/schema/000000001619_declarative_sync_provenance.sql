-- Existing coverage rows were written only by automatic settlement. Commands
-- with no coverage stay unattributed; do not reconstruct it from history.
ALTER TABLE mdm_automatic_declarative_sync_coverage
    ADD COLUMN is_automatic boolean NOT NULL DEFAULT true;

-- New writers must state provenance. Keep the existing grants and cascade.
ALTER TABLE mdm_automatic_declarative_sync_coverage
    ALTER COLUMN is_automatic DROP DEFAULT;
