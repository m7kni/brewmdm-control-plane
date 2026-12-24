-- brewmdm-migration: 293
-- from-digest: 13715552ce75ee74531f568134ad58656c39abf68617456cf347bd1ea806f323
-- to-digest: 0dafb7986b88e71659ed672fd218ddaf0e44c4040d6adcef6ce8f2ba4cf17fe8
-- #4395: the management app on a personal iPhone or iPad under User Enrolment.
-- One table is added, and no stored data changes.

-- The Managed Apple Accounts registered as users of an Apps and Books library, so
-- that the management app's licence can be assigned to the person on a User
-- Enrolment, which has no serial number. id is the clientUserId given to Apple
-- and says nothing about the person. The licence ledger's serial_number columns
-- hold it as the licence's holder, in place of a device's serial number. account
-- is the account the enrolment profile was issued to
-- (mdm_account_driven_issuances). A pending user has no Apple Account associated
-- yet; next_at is when Apple is asked again.
CREATE TABLE public.mdm_apps_books_users (
    id uuid PRIMARY KEY,
    unit_id uuid NOT NULL REFERENCES public.mdm_apps_books_units (id),
    account text NOT NULL CHECK (account <> '' AND octet_length(account) <= 320),
    state text NOT NULL CHECK (state IN ('pending', 'associated')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_at timestamptz NOT NULL,
    UNIQUE (unit_id, account)
);
CREATE INDEX mdm_apps_books_users_due ON public.mdm_apps_books_users (next_at) WHERE state = 'pending';
REVOKE ALL ON public.mdm_apps_books_users FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_apps_books_users TO brewmdm_app;
GRANT UPDATE (state, attempts, next_at) ON public.mdm_apps_books_users TO brewmdm_app;
