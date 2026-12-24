-- brewmdm-migration: 095
-- from-digest: 364110f09038d7bd94f3a5c10a31bc124de4c1b3e28338c9665380eb80dcf03d
-- to-digest: 419a667d568fbe3dcbe32e92abdc48f58a4034e188a922321bab6fe567d52c76

-- Declaration display names also refuse the invisible and bidirectional format
-- characters that make lookalike names: the line and paragraph separators
-- (U+2028, U+2029), the direction marks LRM, RLM and ALM (U+200E, U+200F,
-- U+061C), the zero-width characters U+200B, U+200C, U+200D and U+2060, and the
-- byte order mark U+FEFF. The save service enforces the same set in Go.
--
-- The constraint is NOT VALID on purpose. A name stored before this fragment
-- stays exactly as it was; the brewmdmd declaration-display-name-report command
-- lists the ones the rule now refuses, and renaming or clearing one repairs it.
-- Until then PostgreSQL checks the row on every later write to it, so a
-- declaration still holding a refused name cannot be updated at all, a revision
-- save included, before it is renamed or cleared. Every insert and update of a
-- repaired or new row is checked in full.
ALTER TABLE mdm_declarations
    ADD CONSTRAINT mdm_declarations_display_name_invisible_check
        CHECK (display_name IS NULL
            OR display_name !~ E'[\\u2028\\u2029\\u200E\\u200F\\u061C\\u200B\\u200C\\u200D\\u2060\\uFEFF]') NOT VALID;
