-- This is fleet-wide egress control, not an agent/protocol bound: it limits
-- delivery intents across every notification sink in the control plane.
CREATE TABLE notification_delivery_rate_windows (
    window_started_at timestamptz PRIMARY KEY,
    delivered_count integer NOT NULL CHECK (delivered_count >= 0)
);

CREATE TABLE notification_delivery_rate_drops (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    window_started_at timestamptz NOT NULL REFERENCES notification_delivery_rate_windows (window_started_at),
    subscription_id uuid NOT NULL REFERENCES notification_subscriptions (id),
    event_record_id uuid NOT NULL,
    dropped_at timestamptz NOT NULL,
    UNIQUE (subscription_id, event_record_id)
);

REVOKE ALL ON notification_delivery_rate_windows, notification_delivery_rate_drops FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON notification_delivery_rate_windows TO brewmdm_app;
GRANT SELECT, INSERT ON notification_delivery_rate_drops TO brewmdm_app;
