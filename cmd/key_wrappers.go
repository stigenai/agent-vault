package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Infisical/agent-vault/internal/auth"
	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	vaultcrypto "github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/keywrap/agerecovery"
	"github.com/Infisical/agent-vault/internal/keywrap/awskms"
	"github.com/Infisical/agent-vault/internal/keywrap/openbao"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/Infisical/agent-vault/internal/workloadidentity"
	"github.com/spf13/cobra"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// buildKeyWrappers is a variable so that a test can use a test key provider.
var buildKeyWrappers = buildConfiguredWrappers

func unlockOrSetupWithConfiguredWrappers(
	cmd *cobra.Command,
	db store.Store,
	passwordStdin bool,
	encryption runtimeconfig.Encryption,
	identitySource *workloadidentity.Source,
	authTrustDomains []string,
) (*auth.MasterKey, error) {
	if len(encryption.Wrappers) == 0 {
		return unlockOrSetup(cmd, db, passwordStdin, encryption.LegacyMasterPassword)
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	wrappers, err := buildKeyWrappers(ctx, encryption.Wrappers, identitySource, authTrustDomains)
	if err != nil {
		return nil, err
	}
	return unlockOrSetupWithWrapperSet(cmd, db, passwordStdin, encryption, wrappers)
}

// serverStartActor is the actor of an audit event that a server start writes.
const serverStartActor = "server-start"

// unlockOrSetupWithWrapperSet unlocks, then reports each wrapper row that the
// start stored or changed, also when the start failed after the change.
func unlockOrSetupWithWrapperSet(cmd *cobra.Command, db store.Store, passwordStdin bool, encryption runtimeconfig.Encryption, wrappers map[string]keywrap.KeyWrapper) (*auth.MasterKey, error) {
	persistence, ok := db.(store.KeyRecoveryStore)
	if !ok {
		return nil, errors.New("configured DEK wrappers require wrapping-capable storage")
	}
	ctx := commandContext(cmd)
	before, err := persistence.ListDEKWrappings(ctx, true)
	if err != nil {
		return nil, err
	}
	masterKey, err := unlockWithWrappers(cmd, db, passwordStdin, encryption, wrappers)
	reportWrappingChanges(ctx, cmd.ErrOrStderr(), persistence, wrappers, before)
	if err == nil {
		if rows, listErr := persistence.ListDEKWrappings(ctx, true); listErr == nil {
			reportUnstoredWrappers(cmd.ErrOrStderr(), rows, wrappers)
		}
	}
	return masterKey, err
}

func reportWrappingChanges(ctx context.Context, out io.Writer, persistence store.KeyRecoveryStore, wrappers map[string]keywrap.KeyWrapper, before []store.DEKWrappingRecord) {
	after, err := persistence.ListDEKWrappings(ctx, true)
	if err != nil {
		fmt.Fprintf(out, "warning: cannot report encryption wrapper changes: %v\n", err)
		return
	}
	var oldPrimary, primary store.DEKWrappingRecord
	status := make(map[string]string, len(before))
	for _, row := range before {
		status[row.ID] = row.Status
		if row.Status == store.DEKWrappingPrimary {
			oldPrimary = row
		}
	}
	for _, row := range after {
		if row.Status == store.DEKWrappingPrimary {
			primary = row
		}
	}
	for _, row := range after {
		if status[row.ID] == row.Status {
			continue
		}
		name := "(not configured)"
		for configured, wrapper := range wrappers {
			if wrapper.Identity() == (keywrap.Identity{Provider: row.Provider, KeyID: row.KeyID}) {
				name = configured
			}
		}
		fmt.Fprintf(out, "encryption wrapper stored or changed: name=%q kind=%s key=%s status=%s\n", name, row.Provider, row.KeyID, row.Status)
		// The event uses the key recovery history: the changed row takes the
		// place of the recovery wrapper. A new primary shows the old one there.
		changed := row
		if row.ID == primary.ID && oldPrimary.ID != "" {
			changed = oldPrimary
		}
		if err := persistence.RecordKeyRecoveryEvent(ctx, store.KeyRecoveryEvent{
			ActorID: serverStartActor, ActorSPIFFEID: serverStartActor,
			RecoveryWrappingID: changed.ID, RecoveryProvider: changed.Provider, RecoveryKeyID: changed.KeyID,
			NewPrimaryWrappingID: primary.ID, NewPrimaryProvider: primary.Provider,
			NewPrimaryKeyID: primary.KeyID, NewPrimaryKeyVersion: primary.KeyVersion,
		}); err != nil {
			fmt.Fprintf(out, "warning: cannot write the audit event: %v\n", err)
		}
	}
}

func unlockWithWrappers(cmd *cobra.Command, db store.Store, passwordStdin bool, encryption runtimeconfig.Encryption, wrappers map[string]keywrap.KeyWrapper) (*auth.MasterKey, error) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	persistence, ok := db.(store.KeyWrappingStore)
	if !ok {
		return nil, errors.New("configured DEK wrappers require wrapping-capable storage")
	}
	primaryWrapper := wrappers[encryption.PrimaryWrapper]
	if primaryWrapper == nil {
		return nil, errors.New("configured primary DEK wrapper is unavailable")
	}
	binding, err := keywrap.EnsureInstanceBinding(ctx, persistence)
	if err != nil {
		return nil, err
	}
	passwordStdin, encryption, err = firstKeyWithoutPassword(ctx, db, persistence, wrappers, passwordStdin, encryption, binding)
	if err != nil {
		return nil, err
	}
	persistedPrimary, err := persistence.GetPrimaryDEKWrapping(ctx)
	if err == nil {
		// Once a provider primary exists, provider failure is fatal. Never
		// downgrade to legacy password/plaintext or recovery automatically.
		// A crash after a promotion can leave the removed plaintext DEK in the
		// SQLite WAL.
		if err := persistence.TruncateWAL(ctx); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: %v\n", err)
		}
		currentWrapper := wrapperForIdentity(wrappers, persistedPrimary.Provider, persistedPrimary.KeyID)
		if currentWrapper == nil {
			return nil, fmt.Errorf("persisted primary DEK wrapper %s/%s is not configured", persistedPrimary.Provider, persistedPrimary.KeyID)
		}
		dek, err := keywrap.UnwrapRecord(ctx, persistedPrimary, currentWrapper, binding)
		if err != nil {
			return nil, fmt.Errorf("unwrap configured primary DEK: %w", err)
		}
		defer vaultcrypto.WipeBytes(dek)
		record, err := db.GetMasterKeyRecord(ctx)
		if err != nil {
			return nil, err
		}
		masterKey, err := auth.UnlockWithDEK(dek, buildVerificationRecord(record))
		if err != nil {
			return nil, err
		}
		if passwordWrappingRemoved(record) && encryption.LegacyMasterPassword.IsSet() {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning: a master password is set, but the password wrapping of the encryption key was removed. The password has no effect. Remove it from the configuration.")
		}
		if currentWrapper.Identity() != primaryWrapper.Identity() {
			if _, err := keywrap.EnsurePrimary(ctx, persistence, primaryWrapper, masterKey.Key(), binding); err != nil {
				masterKey.Wipe()
				return nil, fmt.Errorf("rotate DEK to configured primary wrapper: %w", err)
			}
		}
		if err := addMissingRecoveryWrappings(ctx, persistence, wrappers, masterKey.Key(), binding); err != nil {
			masterKey.Wipe()
			return nil, err
		}
		return masterKey, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	masterKey, err := unlockOrSetup(cmd, noNewPasswordCopy{db}, passwordStdin, encryption.LegacyMasterPassword)
	if err != nil {
		return nil, err
	}
	if _, err := keywrap.EnsurePrimary(ctx, persistence, primaryWrapper, masterKey.Key(), binding); err != nil {
		masterKey.Wipe()
		return nil, fmt.Errorf("migrate DEK to configured primary wrapper: %w", err)
	}
	for name, wrapper := range wrappers {
		if name == encryption.PrimaryWrapper {
			continue
		}
		if _, err := keywrap.EnsureAdditional(ctx, persistence, wrapper, masterKey.Key(), binding); err != nil {
			masterKey.Wipe()
			return nil, fmt.Errorf("add DEK wrapping %q: %w", name, err)
		}
	}
	return masterKey, nil
}

// noNewPasswordCopy refuses the first write of a password copy of the DEK. A new
// instance with a provider wrapper takes no master password.
type noNewPasswordCopy struct{ store.Store }

func (db noNewPasswordCopy) SetMasterKeyRecord(ctx context.Context, record *store.MasterKeyRecord) error {
	if record.DEKCiphertext != nil {
		return errors.New("a new instance with a provider wrapper takes no master password, because the password would keep a second copy of the encryption key: remove the master password and start again")
	}
	return db.Store.SetMasterKeyRecord(ctx, record)
}

// addMissingRecoveryWrappings stores each configured age wrapper that was added
// after the first migration. It needs no provider call.
func addMissingRecoveryWrappings(ctx context.Context, persistence store.KeyWrappingStore, wrappers map[string]keywrap.KeyWrapper, dek []byte, binding keywrap.Binding) error {
	rows, err := persistence.ListDEKWrappings(ctx, false)
	if err != nil {
		return err
	}
	for name, wrapper := range wrappers {
		identity := wrapper.Identity()
		stored := slices.ContainsFunc(rows, func(row store.DEKWrappingRecord) bool {
			return row.Provider == identity.Provider && row.KeyID == identity.KeyID
		})
		if identity.Provider != ageProvider || stored {
			continue
		}
		if _, err := keywrap.EnsureAdditional(ctx, persistence, wrapper, dek, binding); err != nil {
			return fmt.Errorf("add DEK wrapping %q: %w", name, err)
		}
	}
	return nil
}

const ageProvider = "age-x25519"

func wrapperForIdentity(wrappers map[string]keywrap.KeyWrapper, provider, keyID string) keywrap.KeyWrapper {
	for _, wrapper := range wrappers {
		identity := wrapper.Identity()
		if identity.Provider == provider && identity.KeyID == keyID {
			return wrapper
		}
	}
	return nil
}

func buildConfiguredWrappers(ctx context.Context, configs []runtimeconfig.KeyWrapperConfig, identitySource *workloadidentity.Source, authTrustDomains []string) (map[string]keywrap.KeyWrapper, error) {
	result := make(map[string]keywrap.KeyWrapper, len(configs))
	for _, config := range configs {
		switch config.Kind {
		case "aws-kms":
			wrapper, err := awskms.New(ctx, awskms.Options{KeyARN: config.AWSKMS.KeyARN, Region: config.AWSKMS.Region})
			if err != nil {
				return nil, fmt.Errorf("configure DEK wrapper %q: %w", config.Name, err)
			}
			result[config.Name] = wrapper
		case "openbao-transit":
			if identitySource == nil {
				return nil, fmt.Errorf("configure DEK wrapper %q: SPIFFE workload identity is required", config.Name)
			}
			domains := make([]spiffeid.TrustDomain, 0)
			// OpenBao is expected in the same explicitly configured trust
			// domains as the Agent Vault listener.
			for _, raw := range authTrustDomains {
				domain, err := spiffeid.TrustDomainFromString(strings.TrimPrefix(raw, "spiffe://"))
				if err != nil {
					return nil, fmt.Errorf("configure DEK wrapper %q: invalid trust domain", config.Name)
				}
				domains = append(domains, domain)
			}
			tokens, err := openbao.NewX509TokenSource(openbao.X509Options{
				Address: config.OpenBao.Address, AuthMount: config.OpenBao.AuthMount,
				Role: config.OpenBao.Role, Source: identitySource, TrustDomains: domains,
			})
			if err != nil {
				return nil, fmt.Errorf("configure DEK wrapper %q: %w", config.Name, err)
			}
			wrapper, err := openbao.New(openbao.Options{
				Address: config.OpenBao.Address, Mount: config.OpenBao.Mount,
				KeyName: config.OpenBao.KeyName, TokenSource: tokens,
			})
			if err != nil {
				return nil, fmt.Errorf("configure DEK wrapper %q: %w", config.Name, err)
			}
			result[config.Name] = wrapper
		case "age-x25519":
			wrapper, err := agerecovery.New(config.Age.Recipient)
			if err != nil {
				return nil, fmt.Errorf("configure DEK wrapper %q: %w", config.Name, err)
			}
			result[config.Name] = wrapper
		}
	}
	return result, nil
}
