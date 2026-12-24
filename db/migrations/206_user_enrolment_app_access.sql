-- brewmdm-migration: 206
-- from-digest: 132b15541c0cdb02108dc67c18e4aff1f0011a60a371a62ad2cf8c48444ccc38
-- to-digest: 51b8d9da330de98b47549a10ad389ec60e39d739894c3ea4a97cb7a84542ca19

-- The served portal creates and reads sign-ins. Only the session ending and
-- profile issuance fields may change after creation.
GRANT SELECT, INSERT ON public.user_enrolment_sign_ins TO brewmdm_app;
GRANT UPDATE (ended_at, profile_challenge_sha256, profile_issued_at) ON public.user_enrolment_sign_ins TO brewmdm_app;
