CREATE TABLE onboarding_checklist_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    dismissed_by_owner_user_id uuid NOT NULL REFERENCES users (id),
    dismissed_at timestamptz NOT NULL
);

REVOKE ALL ON onboarding_checklist_state FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON onboarding_checklist_state TO brewmdm_app;
