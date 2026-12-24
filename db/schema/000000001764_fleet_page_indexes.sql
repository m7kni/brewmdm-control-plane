-- Seek the next device page in creation order, with the ID breaking ties.
CREATE INDEX managed_endpoints_created_page_idx
    ON managed_endpoints (created_at, id) WHERE platform IS NOT NULL;

-- Match the qualified or tapless package identity used by group rules.
CREATE INDEX inventory_package_identity_device_idx
    ON device_homebrew_inventory_current_packages
    ((CASE WHEN tap_key = '' THEN token ELSE tap_key || '/' || token END), device_id);
