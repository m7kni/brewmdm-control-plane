-- brewmdm-migration: 074
-- from-digest: d77a985912fe92e2b831900acb7ddd9159d8c06b03b1326ccca19bd1e9732d52
-- to-digest: 983142237bb8512997ffe3d0ceee9f8a1c74cfa3d741da312f8efbf883e9c063
-- Parse XML key text rather than matching serialized bytes: CDATA, whitespace
-- and character references must not hide delivery-only secrets in the queue.
-- Inspect keys at any depth (and in any namespace); ordinary message text is
-- not a key. Malformed XML fails closed at XMLPARSE.
ALTER TABLE public.mdm_commands DROP CONSTRAINT mdm_commands_destructive_secret_free_check;
ALTER TABLE public.mdm_commands ADD CONSTRAINT mdm_commands_destructive_secret_free_check CHECK (
    request_type NOT IN ('DeviceLock', 'EraseDevice', 'ClearPasscode')
    OR (
        substring(raw_payload FROM 1 FOR 5) = convert_to('<?xml', 'UTF8')
        AND NOT xpath_exists(
            '//*[local-name()="key"][normalize-space(.)="PIN" or normalize-space(.)="UnlockToken"]',
            XMLPARSE(DOCUMENT convert_from(raw_payload, 'UTF8'))
        )
    )
) NOT VALID;
