-- Phone verification by inbound call (Ruut Voice). The user calls a number we
-- show them from the phone being verified; Ruut matches the caller ID and tells
-- us. Proved sessions are then claimed exactly like SMS ones.
ALTER TABLE matrix_msisdn_validations
    ADD COLUMN channel TEXT NOT NULL DEFAULT 'sms',
    ADD COLUMN ruut_session_sid TEXT,
    ADD COLUMN inbound_call_number TEXT,
    ADD COLUMN ruut_checked_at TIMESTAMPTZ;

CREATE INDEX matrix_msisdn_validations_ruut_idx
    ON matrix_msisdn_validations (ruut_session_sid);

-- Every signature-verified Ruut webhook. Ruut retries with the same id, so the
-- primary key is what makes a delivery count once.
CREATE TABLE ruut_voice_webhook_events (
    id TEXT PRIMARY KEY,
    event TEXT NOT NULL,
    payload JSONB NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
