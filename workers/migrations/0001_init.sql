-- MultiCopy D1 schema (M0)
-- Devices registered after pairing. The coordination service is zero-knowledge:
-- it never stores plaintext clipboard content, only device fingerprints.

CREATE TABLE IF NOT EXISTS devices (
  device_id    TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  platform     TEXT NOT NULL,
  pubkey_b64   TEXT NOT NULL,
  created_at   INTEGER NOT NULL
);

-- Trust relationships between paired devices (A trusts B).
CREATE TABLE IF NOT EXISTS trust (
  local_device_id  TEXT NOT NULL,
  peer_device_id   TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  PRIMARY KEY (local_device_id, peer_device_id)
);

CREATE INDEX IF NOT EXISTS idx_trust_local ON trust(local_device_id);
