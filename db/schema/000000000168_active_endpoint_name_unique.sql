CREATE UNIQUE INDEX managed_endpoints_one_active_name
    ON managed_endpoints (name)
    WHERE status = 'active';
