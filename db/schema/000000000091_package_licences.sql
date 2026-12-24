-- Formula licences are observed per package per device. NULL means Homebrew
-- did not state one; casks deliberately remain NULL because the protocol has
-- no cask licence property.
ALTER TABLE device_homebrew_inventory_current_packages
    ADD COLUMN license text;

CREATE INDEX device_homebrew_inventory_current_package_license_idx
    ON device_homebrew_inventory_current_packages (license, device_id)
    WHERE kind = 'formula';

GRANT UPDATE (license) ON device_homebrew_inventory_current_packages TO brewmdm_app;
