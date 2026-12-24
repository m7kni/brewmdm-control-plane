-- #4395: the management app on a personal iPhone or iPad under User Enrolment.

-- The Managed Apple Accounts registered as users of an Apps and Books library, so
-- that the management app's licence can be assigned to the person on a User
-- Enrolment, which has no serial number. id is the clientUserId given to Apple
-- and says nothing about the person. The licence ledger's serial_number columns
-- hold it as the licence's holder, in place of a device's serial number. account
-- is the account the enrolment profile was issued to
-- (mdm_account_driven_issuances). A pending user has no Apple Account associated
-- yet; next_at is when Apple is asked again.
CREATE TABLE mdm_apps_books_users (
    id uuid PRIMARY KEY,
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units (id),
    account text NOT NULL CHECK (account <> '' AND octet_length(account) <= 320),
    state text NOT NULL CHECK (state IN ('pending', 'associated')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_at timestamptz NOT NULL,
    UNIQUE (unit_id, account)
);
CREATE INDEX mdm_apps_books_users_due ON mdm_apps_books_users (next_at) WHERE state = 'pending';
REVOKE ALL ON mdm_apps_books_users FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_apps_books_users TO brewmdm_app;
GRANT UPDATE (state, attempts, next_at) ON mdm_apps_books_users TO brewmdm_app;
