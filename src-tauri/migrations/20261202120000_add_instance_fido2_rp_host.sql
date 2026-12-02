-- [xguard] The security-key relying party host the user confirmed at enrollment, when the
-- instance (Core) host differs from the Edge host the user entered.
CREATE TABLE instance_fido2_rp_host (
    instance_id INTEGER PRIMARY KEY NOT NULL REFERENCES instance (id) ON DELETE CASCADE,
    host TEXT NOT NULL
);
