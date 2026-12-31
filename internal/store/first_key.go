package store

import (
	"context"
	"errors"
	"fmt"
)

// ErrKeyExists tells that the database has a data key already.
var ErrKeyExists = errors.New("the database has a data key")

// ErrKeyRowsLost tells that the database holds a part of a data key, or a
// value that a data key encrypted, but no usable key rows. A new key makes
// that data unreadable.
var ErrKeyRowsLost = errors.New("the database holds encrypted data but its data key rows are lost: " +
	"restore the rows of master_key and dek_wrappings from a backup")

// encryptedRows finds each stored value that uses the data key. If you add a
// table with a ciphertext, add it here.
const encryptedRows = `SELECT
  (SELECT COUNT(*) FROM credentials) +
  (SELECT COUNT(*) FROM proposal_credentials) +
  (SELECT COUNT(*) FROM credential_oauth WHERE client_secret_ct IS NOT NULL OR refresh_token_ct IS NOT NULL) +
  (SELECT COUNT(*) FROM ca_state) +
  (SELECT COUNT(*) FROM dek_wrappings)`

// CreateProviderKey writes the master key record and its primary wrapping in
// one transaction. It writes only to a database with no key and no encrypted
// value. It returns ErrKeyExists or ErrKeyRowsLost if it writes nothing.
func (s *SQLStore) CreateProviderKey(ctx context.Context, record *MasterKeyRecord, wrapping *DEKWrappingRecord, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// The insert comes first: it locks the row, also between processes. A
	// second writer waits for this transaction.
	result, err := tx.ExecContext(ctx, s.dialect.Rebind(`INSERT INTO master_key (id, sentinel, sentinel_nonce)
VALUES (1, ?, ?) ON CONFLICT(id) DO NOTHING`), record.Sentinel, record.SentinelNonce)
	if err != nil {
		return fmt.Errorf("insert master key record: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		var usable bool
		if err := tx.QueryRowContext(ctx, `SELECT dek_plaintext IS NOT NULL OR dek_ciphertext IS NOT NULL
  OR EXISTS (SELECT 1 FROM dek_wrappings) FROM master_key WHERE id = 1`).Scan(&usable); err != nil {
			return fmt.Errorf("read master key record: %w", err)
		}
		if usable {
			return ErrKeyExists
		}
		return ErrKeyRowsLost
	}
	var rows int
	if err := tx.QueryRowContext(ctx, encryptedRows).Scan(&rows); err != nil {
		return fmt.Errorf("look for encrypted data: %w", err)
	}
	if rows != 0 {
		return ErrKeyRowsLost
	}
	id := newUUID()
	if _, err := tx.ExecContext(ctx, s.dialect.Rebind(`INSERT INTO dek_wrappings
(id, master_key_id, provider, key_id, key_version, wrapped_dek, status, verified_at)
VALUES (?, 1, ?, ?, ?, ?, ?, ?)`),
		id, wrapping.Provider, wrapping.KeyID, wrapping.KeyVersion, wrapping.WrappedDEK,
		DEKWrappingPrimary, s.dialect.FormatTime(wrapping.VerifiedAt)); err != nil {
		return fmt.Errorf("insert DEK wrapping: %w", err)
	}
	if err := s.insertKeyRecoveryEventTx(ctx, tx, KeyRecoveryEvent{
		ActorID: actor, ActorSPIFFEID: actor,
		RecoveryWrappingID: id, RecoveryProvider: wrapping.Provider, RecoveryKeyID: wrapping.KeyID,
		NewPrimaryWrappingID: id, NewPrimaryProvider: wrapping.Provider,
		NewPrimaryKeyID: wrapping.KeyID, NewPrimaryKeyVersion: wrapping.KeyVersion,
	}); err != nil {
		return err
	}
	return tx.Commit()
}
