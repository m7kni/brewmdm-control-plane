-- User Enrolment installs belong to the Apps and Books user. Keep the holder
-- on the install even after it retires. A device serial can itself look like
-- a UUID, so only the enrolment type identifies rows to move.
ALTER TABLE public.mdm_apps_books_installs
    ADD COLUMN client_user_id uuid REFERENCES public.mdm_apps_books_users (id),
    ALTER COLUMN serial_number DROP NOT NULL;

UPDATE public.mdm_apps_books_installs i
SET client_user_id = i.serial_number::uuid, serial_number = NULL
FROM public.mdm_enrolments e
WHERE e.id = i.enrolment_id AND e.enrolment_type = 'user-enrollment-device';

ALTER TABLE public.mdm_apps_books_installs
    ADD CONSTRAINT mdm_apps_books_installs_one_holder
    CHECK ((serial_number IS NULL) <> (client_user_id IS NULL));
