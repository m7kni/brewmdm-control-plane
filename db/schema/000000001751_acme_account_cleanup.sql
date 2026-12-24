-- The maintenance pass removes accounts that never had an order accepted, so
-- that an anonymous client cannot fill the table.
GRANT DELETE ON mdm_acme_accounts TO brewmdm_app;
