-- Rescue asset registry, milestone 1: equipment and watercraft.
CREATE TABLE asset (
  id          INTEGER PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('watercraft', 'equipment')),
  name        TEXT NOT NULL,
  station     TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('ready', 'deployed', 'maintenance')),
  updated_at  TEXT NOT NULL
);

CREATE INDEX asset_station ON asset (station);
