-- Only deliveries explicitly created in the private hosted composition can
-- acquire hosted access. Neither an existing URL nor an old command body is
-- evidence of hosted issuance. No historical delivery is backfilled.
CREATE TABLE mdm_hosted_package_deliveries (
    delivery_id uuid PRIMARY KEY REFERENCES mdm_enterprise_application_deliveries(id) ON DELETE CASCADE
);

REVOKE ALL ON mdm_hosted_package_deliveries FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_hosted_package_deliveries TO brewmdm_app;
