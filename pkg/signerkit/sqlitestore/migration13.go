package sqlitestore

// approvalMigration13SQL adds the signer's own server list. server_list_state
// is one row: whether server names are checked, and which change came last.
// swept_revision is behind revision until every open request that a change
// ended has been ended.
//
// A host key with an account names one server, so that pair is the key of
// server_host_keys. What a server reported about its keys goes with the host
// key it reported under. The index on the names holds all of server_host_keys:
// without the fingerprint in it, SQLite builds an index on the account alone at
// every read of the list.
//
// idx_approvals_v2_open holds the open approvals, which every new request
// counts. SQLite uses it only for a condition that is written like this one:
// liveV2Predicate, and its copy in the hosted package.
const approvalMigration13SQL = `
CREATE TABLE IF NOT EXISTS server_list_state (
 id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
 revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0), changed_by TEXT, changed_at INTEGER,
 swept_revision INTEGER NOT NULL DEFAULT 0 CHECK (swept_revision BETWEEN 0 AND revision),
 CHECK ((revision = 0) = (changed_by IS NULL) AND (revision = 0) = (changed_at IS NULL)));
INSERT OR IGNORE INTO server_list_state(id) VALUES (1);
CREATE TABLE IF NOT EXISTS servers (
 name_key TEXT PRIMARY KEY CHECK (name_key = lower(name)), name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
 account TEXT NOT NULL CHECK (length(account) BETWEEN 1 AND 64), read_only INTEGER NOT NULL CHECK (read_only IN (0,1)),
 host TEXT NOT NULL CHECK (length(host) > 0), port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
 enrolled_by TEXT NOT NULL, enrolled_at INTEGER NOT NULL, UNIQUE (name_key, account));
CREATE TABLE IF NOT EXISTS server_host_keys (
 fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 50 AND fingerprint GLOB 'SHA256:*'),
 account TEXT NOT NULL, name_key TEXT NOT NULL, PRIMARY KEY (fingerprint, account),
 FOREIGN KEY (name_key, account) REFERENCES servers(name_key, account) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS idx_server_host_keys_name ON server_host_keys(name_key, account, fingerprint);
CREATE TABLE IF NOT EXISTS server_reports (
 fingerprint TEXT NOT NULL, account TEXT NOT NULL, key_ids TEXT NOT NULL,
 reported_by TEXT NOT NULL, reported_at INTEGER NOT NULL, PRIMARY KEY (fingerprint, account),
 FOREIGN KEY (fingerprint, account) REFERENCES server_host_keys(fingerprint, account) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS idx_approvals_v2_open ON approvals_v2(client_id)
 WHERE (decision_status IS NULL OR (decision_status='approved' AND class<>'settled' AND mint_state IN ('none','bytes') AND final_class IS NULL));
`
