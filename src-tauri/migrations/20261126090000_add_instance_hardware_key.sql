-- [XGuard Wave B] Tracks the enrolled hardware device key fingerprint and backing per
-- instance so registration happens once per device key and re-triggers when needed.
CREATE TABLE instance_hardware_key (
    instance_id INTEGER PRIMARY KEY NOT NULL REFERENCES instance(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    backing TEXT NOT NULL,
    registered_at INTEGER NOT NULL
);
