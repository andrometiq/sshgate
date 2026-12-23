package sqlitestore

// approvalMigration12SQL adds the machine clients of the hosted signer.
//
// Rows of machine_clients are never deleted: the name is part of every
// record's key, so a new machine under an old name would inherit its records.
// machine_client_keys remembers every hash that was ever a token or a file
// key, so a retired key can't come back under another name.
//
// owner is NULL only for a client from the key file whose name is no
// operator's. key_file_sha256 is the last key taken from the file, NULL for a
// client added by command.
const approvalMigration12SQL = `
CREATE TABLE IF NOT EXISTS machine_client_keys (
  sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  client TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS machine_clients (
  id              TEXT PRIMARY KEY CHECK (id <> ''),
  token_sha256    TEXT NOT NULL UNIQUE REFERENCES machine_client_keys(sha256),
  key_file_sha256 TEXT REFERENCES machine_client_keys(sha256),
  owner           TEXT REFERENCES users(id),
  created_at      INTEGER NOT NULL,
  token_at        INTEGER NOT NULL,
  revoked_at      INTEGER,
  revoked_by      TEXT REFERENCES users(id),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  CHECK (owner IS NOT NULL OR key_file_sha256 IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_machine_clients_name ON machine_clients(id COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_requests_client ON requests(client_id, created_at);
`
