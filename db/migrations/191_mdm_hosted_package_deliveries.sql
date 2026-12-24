-- brewmdm-migration: 191
-- from-digest: 8b98f7a145a4b79a9998290c9b4337fa3831d113a618a55ce37b2e6e66b6407d
-- to-digest: dc196acb517a7ed884d4f402394482f4d0472ac71a394e45bf0d3b7f8388dd9e

-- Only deliveries explicitly created in the private hosted composition can
-- acquire hosted access. Neither an existing URL nor an old command body is
-- evidence of hosted issuance. No historical delivery is backfilled.
CREATE TABLE mdm_hosted_package_deliveries (
    delivery_id uuid PRIMARY KEY REFERENCES mdm_enterprise_application_deliveries(id) ON DELETE CASCADE
);

REVOKE ALL ON mdm_hosted_package_deliveries FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_hosted_package_deliveries TO brewmdm_app;
