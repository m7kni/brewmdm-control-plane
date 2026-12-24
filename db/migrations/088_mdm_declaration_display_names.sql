-- brewmdm-migration: 088
-- from-digest: c584256efe70336c4a913fca801f8c9fe4303753315a85e4c3e00af54a3d3ff7
-- to-digest: 29411af8d3829217811ae0bc02b6b05f484be94313e55cb89c5f057a527de03f

-- Operator-chosen display name of a declaration, and the user who saved each
-- revision. The name belongs to the declaration (it follows the current
-- configuration, not one revision). The byte bound lives in
-- api/admin-api-limits.v1.json and is enforced by the save service, never here.
-- Declarations that were not saved through the operator route (profile routes,
-- agent packages, status subscriptions) and every revision saved before this
-- fragment keep NULL. The CHECK is the part of the name rule SQL can express
-- (no C0, DEL or C1 controls, no bidi embedding/override/isolate characters, no
-- leading or trailing whitespace); the save service enforces the full rule.
ALTER TABLE mdm_declarations
    ADD COLUMN display_name text,
    ADD CONSTRAINT mdm_declarations_display_name_check
        CHECK (display_name IS NULL OR (octet_length(display_name) > 0
            AND display_name !~ E'[\\x01-\\x1F\\x7F-\\x9F\\u202A-\\u202E\\u2066-\\u2069]'
            AND display_name !~ E'^[[:space:]]|[[:space:]]$'));

GRANT UPDATE (display_name) ON mdm_declarations TO brewmdm_app;

-- Revisions are append-only; the author is written by the same INSERT that
-- creates the revision and can never be changed afterwards.
ALTER TABLE mdm_declaration_revisions
    ADD COLUMN author_user_id uuid REFERENCES users(id);
