package sqlitestore

// approvalMigration11SQL adds the partial index backing ListLiveV2 (v0.4 SLC-9).
const approvalMigration11SQL = `
CREATE INDEX IF NOT EXISTS idx_approvals_v2_live
 ON approvals_v2(last_window_end)
 WHERE decision_status='approved' AND class='live';
`
