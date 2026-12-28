package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/Infisical/agent-vault/internal/auth"
	"github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/pidfile"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/spf13/cobra"
)

// Tests replace the prompts to change the database while a command waits.
var (
	promptPassword    = auth.PromptPassword
	promptNewPassword = auth.PromptNewPassword
)

var masterPasswordCmd = &cobra.Command{
	Use:   "master-password",
	Short: "Manage the master password that protects the encryption key",
}

var masterPasswordSetCmd = &cobra.Command{
	Use:   "set",
	Short: "Set a master password on a passwordless instance",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		force, _ := cmd.Flags().GetBool("force")
		if err := ensureServerStopped(force); err != nil {
			return err
		}

		db, cleanup, err := openDB()
		if err != nil {
			return err
		}
		defer cleanup()

		ctx := context.Background()
		record, err := db.GetMasterKeyRecord(ctx)
		if err != nil {
			return fmt.Errorf("reading master key record: %w", err)
		}
		if record == nil {
			return fmt.Errorf("no master key record found — run 'agent-vault server' first")
		}
		if err := refuseWithProviderPrimary(ctx, db); err != nil {
			return err
		}
		if passwordWrappingRemoved(record) {
			return errPasswordWrappingRemoved
		}
		if record.DEKPlaintext == nil {
			return fmt.Errorf("instance already has a master password — use 'agent-vault master-password change' instead")
		}

		// Load the DEK and verify the sentinel.
		verRec := buildVerificationRecord(record)
		mk, err := auth.UnlockPasswordless(verRec)
		if err != nil {
			return fmt.Errorf("failed to load encryption key: %w", err)
		}
		defer mk.Wipe()

		// Prompt for the new password.
		newPw, err := promptNewPassword(
			"New master password: ",
			"Confirm master password: ",
		)
		if err != nil {
			return fmt.Errorf("password input: %w", err)
		}
		if len(newPw) == 0 {
			return fmt.Errorf("password cannot be empty")
		}

		// Wrap the DEK under the new KEK.
		salt, dekCT, dekNonce, params, err := auth.WrapDEK(mk.Key(), newPw)
		crypto.WipeBytes(newPw)
		if err != nil {
			return fmt.Errorf("wrapping encryption key: %w", err)
		}

		// Update the record: set wrapped DEK, clear plaintext DEK.
		record.DEKCiphertext = dekCT
		record.DEKNonce = dekNonce
		record.DEKPlaintext = nil
		record.Salt = salt
		record.KDFTime = &params.Time
		record.KDFMemory = &params.Memory
		record.KDFThreads = &params.Threads

		if err := writePasswordRecord(ctx, db, record); err != nil {
			return err
		}

		fmt.Fprintf(cmd.OutOrStdout(), "%s Master password set. The server will require this password on startup.\n", successText("✓"))
		return nil
	},
}

var masterPasswordChangeCmd = &cobra.Command{
	Use:   "change",
	Short: "Change the master password",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		force, _ := cmd.Flags().GetBool("force")
		if err := ensureServerStopped(force); err != nil {
			return err
		}

		db, cleanup, err := openDB()
		if err != nil {
			return err
		}
		defer cleanup()

		ctx := context.Background()
		record, err := db.GetMasterKeyRecord(ctx)
		if err != nil {
			return fmt.Errorf("reading master key record: %w", err)
		}
		if record == nil {
			return fmt.Errorf("no master key record found — run 'agent-vault server' first")
		}
		if err := refuseWithProviderPrimary(ctx, db); err != nil {
			return err
		}
		if passwordWrappingRemoved(record) {
			return errPasswordWrappingRemoved
		}
		if record.DEKCiphertext == nil {
			return fmt.Errorf("instance has no master password — use 'agent-vault master-password set' instead")
		}

		// Prompt for the current password and unlock.
		currentPw, err := promptPassword("Current master password: ")
		if err != nil {
			return fmt.Errorf("password input: %w", err)
		}

		verRec := buildVerificationRecord(record)
		mk, err := auth.Unlock(currentPw, verRec)
		crypto.WipeBytes(currentPw)
		if err != nil {
			return fmt.Errorf("wrong password")
		}
		defer mk.Wipe()

		// Prompt for the new password.
		newPw, err := promptNewPassword(
			"New master password: ",
			"Confirm new master password: ",
		)
		if err != nil {
			return fmt.Errorf("password input: %w", err)
		}
		if len(newPw) == 0 {
			return fmt.Errorf("password cannot be empty")
		}

		// Re-wrap the DEK under the new KEK.
		salt, dekCT, dekNonce, params, err := auth.WrapDEK(mk.Key(), newPw)
		crypto.WipeBytes(newPw)
		if err != nil {
			return fmt.Errorf("wrapping encryption key: %w", err)
		}

		// Update the record with the new wrapped DEK.
		record.DEKCiphertext = dekCT
		record.DEKNonce = dekNonce
		record.Salt = salt
		record.KDFTime = &params.Time
		record.KDFMemory = &params.Memory
		record.KDFThreads = &params.Threads

		if err := writePasswordRecord(ctx, db, record); err != nil {
			return err
		}

		fmt.Fprintf(cmd.OutOrStdout(), "%s Master password changed. No credentials were re-encrypted.\n", successText("✓"))
		return nil
	},
}

var masterPasswordRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Remove the master password (switch to passwordless mode)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		force, _ := cmd.Flags().GetBool("force")
		if err := ensureServerStopped(force); err != nil {
			return err
		}

		db, cleanup, err := openDB()
		if err != nil {
			return err
		}
		defer cleanup()

		ctx := context.Background()
		record, err := db.GetMasterKeyRecord(ctx)
		if err != nil {
			return fmt.Errorf("reading master key record: %w", err)
		}
		if record == nil {
			return fmt.Errorf("no master key record found — run 'agent-vault server' first")
		}
		if err := refuseWithProviderPrimary(ctx, db); err != nil {
			return err
		}
		if passwordWrappingRemoved(record) {
			return errPasswordWrappingRemoved
		}
		if record.DEKCiphertext == nil {
			return fmt.Errorf("instance already has no master password")
		}

		// Prompt for the current password and unlock.
		currentPw, err := promptPassword("Current master password: ")
		if err != nil {
			return fmt.Errorf("password input: %w", err)
		}

		verRec := buildVerificationRecord(record)
		mk, err := auth.Unlock(currentPw, verRec)
		crypto.WipeBytes(currentPw)
		if err != nil {
			return fmt.Errorf("wrong password")
		}
		defer mk.Wipe()

		// Store the DEK in plaintext, clear the wrapped DEK.
		dekCopy := make([]byte, len(mk.Key()))
		copy(dekCopy, mk.Key())

		record.DEKPlaintext = dekCopy
		record.DEKCiphertext = nil
		record.DEKNonce = nil
		record.Salt = nil
		record.KDFTime = nil
		record.KDFMemory = nil
		record.KDFThreads = nil

		if err := writePasswordRecord(ctx, db, record); err != nil {
			return err
		}

		fmt.Fprintf(cmd.OutOrStdout(), "%s Master password removed. The encryption key is now stored in plaintext.\n", successText("✓"))
		fmt.Fprintln(cmd.OutOrStderr(), "Security now depends on filesystem access controls.")
		return nil
	},
}

// refuseWithProviderPrimary stops each master-password command when a provider
// wrapping is primary. "set" and "change" would make a new password copy of the
// DEK, and "remove" would store the DEK in plaintext.
func refuseWithProviderPrimary(ctx context.Context, db store.Store) error {
	wrappings, ok := db.(store.DEKWrappingStore)
	if !ok {
		return nil
	}
	primary, err := wrappings.GetPrimaryDEKWrapping(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking for a provider wrapping: %w", err)
	}
	return providerPrimaryError(primary.Provider)
}

func providerPrimaryError(provider string) error {
	return fmt.Errorf("a %s wrapping of the encryption key is primary: master-password commands cannot run; to remove the password copy, use 'agent-vault owner key-recovery retire-password'", provider)
}

// writePasswordRecord checks again in the write transaction, because a provider
// can become primary while a command waits at its prompt.
func writePasswordRecord(ctx context.Context, db store.Store, record *store.MasterKeyRecord) error {
	err := db.UpdateMasterKeyRecordWithoutProvider(ctx, record)
	if errors.Is(err, store.ErrProviderPrimary) {
		return providerPrimaryError("provider")
	}
	if err != nil {
		return fmt.Errorf("persisting updated record: %w", err)
	}
	return nil
}

// ensureServerStopped checks that no server process is running.
// Master password operations require exclusive access to the database.
func ensureServerStopped(force bool) error {
	if os.Getenv("DATABASE_URL") != "" {
		if !force {
			fmt.Fprintln(os.Stderr,
				"DATABASE_URL is set, which means multiple instances may share this database.",
				"To proceed: stop ALL instances, then re-run this command with --force.",
				"After the change, update AGENT_VAULT_MASTER_PASSWORD in your secret store",
				"before restarting any instance.",
			)
			return fmt.Errorf("master-password commands require --force when DATABASE_URL is set")
		}
		fmt.Fprintln(os.Stderr,
			"WARNING: DATABASE_URL is set. Make sure ALL instances sharing this database",
			"are stopped. After the change, update AGENT_VAULT_MASTER_PASSWORD in your",
			"secret store before restarting any instance.",
		)
	}
	pid, err := pidfile.Read()
	if err == nil && pidfile.IsRunning(pid) {
		return fmt.Errorf("server is running (PID %d) -- stop it first with 'agent-vault server stop'", pid)
	}
	return nil
}

// openDB opens the store, using DATABASE_URL when set or the default
// SQLite path otherwise.
func openDB() (store.Store, func(), error) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL != "" {
		db, err := store.OpenStore(store.StoreConfig{DatabaseURL: dbURL})
		if err != nil {
			return nil, nil, fmt.Errorf("opening store: %w", err)
		}
		return db, func() { _ = db.Close() }, nil
	}

	dbPath, err := store.DefaultDBPath()
	if err != nil {
		return nil, nil, fmt.Errorf("resolving db path: %w", err)
	}
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("database not found at %s -- run 'agent-vault server' first", dbPath)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("opening store: %w", err)
	}
	return db, func() { _ = db.Close() }, nil
}

func init() {
	for _, sub := range []*cobra.Command{masterPasswordSetCmd, masterPasswordChangeCmd, masterPasswordRemoveCmd} {
		sub.Flags().Bool("force", false, "proceed even when DATABASE_URL is set (requires all instances to be stopped)")
	}
	masterPasswordCmd.AddCommand(masterPasswordSetCmd)
	masterPasswordCmd.AddCommand(masterPasswordChangeCmd)
	masterPasswordCmd.AddCommand(masterPasswordRemoveCmd)
	rootCmd.AddCommand(masterPasswordCmd)
}
