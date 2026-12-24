-- The served portal creates and reads sign-ins. Only the session ending and
-- profile issuance fields may change after creation.
GRANT SELECT, INSERT ON public.user_enrolment_sign_ins TO brewmdm_app;
GRANT UPDATE (ended_at, profile_challenge_sha256, profile_issued_at) ON public.user_enrolment_sign_ins TO brewmdm_app;
