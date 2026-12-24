-- Only one command may be in flight at a time per enrolment.
CREATE UNIQUE INDEX mdm_enrolment_queue_one_in_flight_idx
    ON mdm_enrolment_queue (enrolment_id)
    WHERE state = 'in_flight';
