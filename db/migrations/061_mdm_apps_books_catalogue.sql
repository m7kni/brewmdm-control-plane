-- brewmdm-migration: 061
-- from-digest: 15ec11ca795ee5db428bd41ab2f6bbdc7312df8d6246071e1da9b148a491e525
-- to-digest: 2e91cb9e8b176d28b901a64e8ceedfe288d5aab42ff84d680e142d137f13279e
-- Apps and Books catalogue asset observations. A retained snapshot holds the
-- typed rows of exactly one recorded Get Assets page; one page is never a
-- complete catalogue. No token, mdmInfo, response body or URL is retained.
-- Metadata observations are separate and have no storage here. A missing count
-- or flag stays NULL (unknown), never zero or false; unlimited rows carry no
-- finite count columns.
CREATE TABLE mdm_apps_books_catalogue_snapshots (
    id uuid PRIMARY KEY,
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units(id),
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at)),
    coverage text NOT NULL CHECK (coverage IN ('partial','complete')),
    unlimited boolean NOT NULL,
    page_index integer NOT NULL CHECK (page_index >= 0),
    next_page_index integer,
    total_pages integer NOT NULL CHECK (total_pages >= 0),
    page_size integer NOT NULL CHECK (page_size >= 0),
    version_id text NOT NULL CHECK (version_id <> ''),
    CHECK ((total_pages = 0 AND page_index = 0 AND page_size = 0 AND next_page_index IS NULL) OR page_index < total_pages),
    CHECK (next_page_index IS NULL OR (next_page_index > page_index AND next_page_index < total_pages)),
    UNIQUE (id,unit_id),
    UNIQUE (id,unlimited)
);
CREATE TABLE mdm_apps_books_catalogue_rows (
    snapshot_id uuid NOT NULL,
    unlimited boolean NOT NULL,
    row_position integer NOT NULL CHECK (row_position >= 0),
    adam_id text NOT NULL CHECK (adam_id <> ''),
    pricing_param text NOT NULL CHECK (pricing_param <> ''),
    product_type text CHECK (product_type <> ''),
    device_assignable boolean,
    revocable boolean,
    supported_platforms text[] CHECK (array_position(supported_platforms,NULL) IS NULL AND array_position(supported_platforms,'') IS NULL),
    assigned_count integer CHECK (assigned_count >= 0),
    available_count integer CHECK (available_count >= 0),
    total_count integer CHECK (total_count >= 0),
    retired_count integer CHECK (retired_count >= 0),
    PRIMARY KEY (snapshot_id,adam_id,pricing_param),
    UNIQUE (snapshot_id,row_position),
    FOREIGN KEY (snapshot_id,unlimited) REFERENCES mdm_apps_books_catalogue_snapshots(id,unlimited) ON DELETE CASCADE,
    CHECK (NOT unlimited OR (available_count IS NULL AND total_count IS NULL AND retired_count IS NULL))
);
-- One asset observation per unit. A failed refresh keeps the retained snapshot
-- and its recorded_at and marks only the latest attempt unavailable.
CREATE TABLE mdm_apps_books_catalogue_asset_observations (
    unit_id uuid PRIMARY KEY REFERENCES mdm_apps_books_units(id),
    snapshot_id uuid UNIQUE,
    latest_attempt_outcome text NOT NULL CHECK (latest_attempt_outcome IN ('recorded','unavailable')),
    latest_attempt_at timestamptz NOT NULL CHECK (isfinite(latest_attempt_at)),
    FOREIGN KEY (snapshot_id,unit_id) REFERENCES mdm_apps_books_catalogue_snapshots(id,unit_id),
    CHECK (latest_attempt_outcome = 'unavailable' OR snapshot_id IS NOT NULL)
);
REVOKE ALL ON mdm_apps_books_catalogue_snapshots,mdm_apps_books_catalogue_rows,mdm_apps_books_catalogue_asset_observations FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_apps_books_catalogue_snapshots,mdm_apps_books_catalogue_rows,mdm_apps_books_catalogue_asset_observations TO brewmdm_app;
-- Only a superseded snapshot is removed, in the transaction that replaces it;
-- its rows follow by ON DELETE CASCADE, so rows carry no DELETE grant.
GRANT DELETE ON mdm_apps_books_catalogue_snapshots TO brewmdm_app;
GRANT UPDATE(snapshot_id,latest_attempt_outcome,latest_attempt_at) ON mdm_apps_books_catalogue_asset_observations TO brewmdm_app;
