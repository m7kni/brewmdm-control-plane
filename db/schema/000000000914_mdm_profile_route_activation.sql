-- Profile routing owns the legacy configuration and its predicate-free
-- simple activation. All other declarations remain operator-owned.
ALTER TABLE mdm_declarations DROP CONSTRAINT mdm_declarations_legacy_origin_check;
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_legacy_origin_check CHECK (
    (declaration_type <> 'com.apple.configuration.legacy' OR origin = 'profile_route')
    AND (origin <> 'profile_route' OR
        (declaration_class = 'configuration' AND declaration_type = 'com.apple.configuration.legacy') OR
        (declaration_class = 'activation' AND declaration_type = 'com.apple.activation.simple'))
) NOT VALID;
