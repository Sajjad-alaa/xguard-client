-- [XGuard] What the posture probes of a location look for: the forbidden-process watchlist and
-- the corporate root CA thumbprints of the location's posture policies (JSON, from
-- DeviceConfig.posture_probes).
CREATE TABLE location_posture_probes (
    location_id INTEGER PRIMARY KEY NOT NULL REFERENCES location(id) ON DELETE CASCADE,
    config TEXT NOT NULL
);
