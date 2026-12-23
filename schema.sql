CREATE TABLE IF NOT EXISTS relay (
 id INTEGER PRIMARY KEY CHECK(id=1), last_seen INTEGER, request_id TEXT,
 requested_at INTEGER, expires_at INTEGER,
 status TEXT NOT NULL DEFAULT 'idle' CHECK(status IN ('idle','pending','expired','sent','reachable','failed')), ack_at INTEGER
);
INSERT OR IGNORE INTO relay(id,status) VALUES(1,'idle');
CREATE TABLE IF NOT EXISTS alice_link (
 id INTEGER PRIMARY KEY CHECK(id=1), setup_hash TEXT NOT NULL, setup_expires INTEGER NOT NULL,
 setup_done INTEGER NOT NULL DEFAULT 0, client_hash TEXT, pair_hash TEXT, pair_expires INTEGER,
 code_hash TEXT, code_expires INTEGER, access_hash TEXT, access_expires INTEGER,
 refresh_hash TEXT, refresh_expires INTEGER
);
CREATE TABLE IF NOT EXISTS alice_diagnostic (id INTEGER PRIMARY KEY CHECK(id=1), stage TEXT, detail TEXT, updated_at INTEGER);
INSERT OR IGNORE INTO alice_diagnostic(id,stage,detail,updated_at) VALUES(1,'ready','',unixepoch());
