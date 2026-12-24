-- #4672: one apply credential use saves every setting that apply changes.
ALTER TABLE runtime_settings DROP CONSTRAINT runtime_settings_agent_use_id_key;
