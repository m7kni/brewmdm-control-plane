-- brewmdm-migration: 300
-- from-digest: dfa59d107208271a03b7b6081e5c2386b53e794e995085f837e37f83223e2ce4
-- to-digest: ac51b7311b38a2ec0a0385683bbfdc631d6851d35e2a709fceb79a0d302b19eb
-- What an advisory source last said about each installed version. A source that
-- limits requests cannot be asked about every version in one refresh, so the
-- answers are kept and the versions take turns. The NVD (ecosystem CPE) is the
-- only writer today. Rows exist only for versions that are installed now.
CREATE TABLE advisory_source_answers (
    ecosystem text NOT NULL CHECK (ecosystem <> ''),
    name text NOT NULL CHECK (name <> ''),
    version text NOT NULL CHECK (version <> ''),
    target text NOT NULL,
    -- The turn: the version asked longest ago, or never, is asked next.
    asked_at timestamptz CHECK (isfinite(asked_at)),
    -- Null until the source has answered. An answer is never dated by a failure.
    answered_at timestamptz CHECK (isfinite(answered_at)),
    incomplete boolean NOT NULL DEFAULT false,
    findings jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(findings) = 'array'),
    PRIMARY KEY (ecosystem, name, version, target),
    CHECK (answered_at IS NULL OR asked_at IS NOT NULL)
);
REVOKE ALL ON advisory_source_answers FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON advisory_source_answers TO brewmdm_app;
