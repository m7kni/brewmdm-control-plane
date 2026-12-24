-- #4321: an Optional app.managed declaration becomes Required in place. Taking
-- it away and publishing another would make the device remove the app.

-- The code changes this column in one way only: Optional to Required, on a live
-- install that went by declaration.
GRANT UPDATE (install_mode) ON public.mdm_apps_books_installs TO brewmdm_app;

-- A user may ask again for an app whose declaration stays in place, so one
-- declared install can serve a later request. An app has one open request on a
-- Mac, so two open requests never share an install.
ALTER TABLE public.mdm_licensed_self_service_fulfilments
    DROP CONSTRAINT mdm_licensed_self_service_fulfilments_install_id_key;
CREATE INDEX mdm_licensed_self_service_fulfilments_install_idx
    ON public.mdm_licensed_self_service_fulfilments (install_id);

-- A request is fulfilled by an install made after it. The one older install it
-- may name is the live install of the same app on the same enrolment that went by
-- declaration, while that declaration is still assigned and the Mac is still in
-- the request's authentication generation. An older command never counts.
CREATE OR REPLACE FUNCTION public.mdm_licensed_self_service_fulfilments_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.confirmed_at IS NOT NULL OR NEW.confirmed_at IS NULL THEN
            RAISE EXCEPTION 'licensed request confirmation is recorded once' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT EXISTS (SELECT FROM public.mdm_licensed_self_service_requests r
        JOIN public.mdm_apps_books_installs i ON (i.unit_id, i.adam_id, i.pricing_param, i.enrolment_id) = (r.unit_id, r.adam_id, r.pricing_param, r.enrolment_id)
        JOIN public.mdm_enrolments e ON e.id = r.enrolment_id
        JOIN public.mdm_devices d ON d.device_channel_id = e.device_channel_id
        WHERE r.id = NEW.request_id AND i.id = NEW.install_id AND i.install_mode = 'Required'
          AND (i.created_at >= r.requested_at
            OR (i.declaration_id IS NOT NULL AND i.retired_at IS NULL
              AND d.authentication_generation = r.authentication_generation
              AND EXISTS (SELECT FROM public.mdm_declaration_assignments a
                WHERE a.declaration_id = i.declaration_id AND a.enrolment_id = i.enrolment_id AND a.cohort_workload_id IS NULL)))) THEN
        RAISE EXCEPTION 'install was not made for this licensed request' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
