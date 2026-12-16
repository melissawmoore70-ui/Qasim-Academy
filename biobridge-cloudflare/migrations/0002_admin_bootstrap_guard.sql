CREATE TABLE IF NOT EXISTS admin_bootstrap_guard (
  singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
  claimed_at INTEGER NOT NULL
);
