-- brewmdm-migration: 283
-- from-digest: 7f80ce413a98032f975986cca6d22a378d105e75cec00be0c6eceadfdf9bab2c
-- to-digest: f5d62955214fb194438f269adbc78d6c230ee23538f866dfa358efdb68fad0f8
-- #4336: one row for each running control plane process (a node), with the
-- heartbeat every liveness comparison reads on the database clock. The host
-- label comes from the process environment and is rendered in the console, so
-- it is held to printable ASCII. The fingerprint is a hash of start-up settings
-- that are not secret; the key versions are the wrapping-key versions the node
-- was started with, current first.
CREATE TABLE public.control_plane_nodes (
    node_id            uuid PRIMARY KEY,
    host_label         text NOT NULL CHECK (host_label COLLATE "C" ~ '^[ -~]{1,255}$'),
    release_version    text NOT NULL CHECK (length(release_version) BETWEEN 1 AND 128),
    schema_digest      text NOT NULL CHECK (schema_digest ~ '^[0-9a-f]{64}$'),
    config_fingerprint bytea NOT NULL CHECK (octet_length(config_fingerprint) = 32),
    dek_key_versions   integer[] NOT NULL CHECK (cardinality(dek_key_versions) BETWEEN 1 AND 2),
    state              text NOT NULL CHECK (state IN ('starting', 'serving', 'draining')),
    drain_reason       text CHECK (drain_reason IN ('shutdown', 'superseded')),
    started_at         timestamptz NOT NULL,
    last_seen_at       timestamptz NOT NULL,
    CHECK ((state = 'draining') = (drain_reason IS NOT NULL))
);

-- The one lease for scheduled work. Its single row is seeded here and the
-- application may only read and update it. A holder that is deleted leaves the
-- lease free.
CREATE TABLE public.control_plane_leases (
    name           text PRIMARY KEY CHECK (name IN ('maintenance')),
    holder_node_id uuid REFERENCES public.control_plane_nodes (node_id) ON DELETE SET NULL,
    generation     bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
    acquired_at    timestamptz,
    expires_at     timestamptz,
    CHECK ((holder_node_id IS NULL) OR (acquired_at IS NOT NULL AND expires_at IS NOT NULL))
);
INSERT INTO public.control_plane_leases (name) VALUES ('maintenance');

-- The marker each shared package store carries, so that every node can prove
-- it sees the same directory.
CREATE TABLE public.control_plane_shared_stores (
    store      text PRIMARY KEY CHECK (store IN ('endpoint-update-packages', 'package-catalogue')),
    store_id   uuid NOT NULL,
    created_at timestamptz NOT NULL
);

REVOKE ALL ON public.control_plane_nodes, public.control_plane_leases, public.control_plane_shared_stores FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.control_plane_nodes TO brewmdm_app;
GRANT SELECT, UPDATE ON public.control_plane_leases TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON public.control_plane_shared_stores TO brewmdm_app;
