package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/Infisical/agent-vault/internal/fleetconfig"
	"github.com/Infisical/agent-vault/internal/fleetplan"
	"github.com/Infisical/agent-vault/internal/secretprovider"
	"github.com/Infisical/agent-vault/internal/server"
	"github.com/spf13/cobra"
)

// maxFleetStartFileBytes limits the fleet file of the load at server start.
const maxFleetStartFileBytes = 1 << 20

// startFleetProviders resolves provider imports with the providers of the
// server. It accepts the same provider kinds as "config apply".
type startFleetProviders struct{ registry *secretprovider.Registry }

func (p startFleetProviders) Parse(name, raw string) (secretprovider.Reference, error) {
	if p.registry == nil {
		return nil, secretprovider.NewError(secretprovider.CodeProviderNotFound)
	}
	reference, err := p.registry.Parse(name, raw)
	if err != nil {
		return nil, err
	}
	switch reference.ProviderKind() {
	case secretprovider.KindAWSSecretsManager, secretprovider.KindOpenBaoKV2, secretprovider.KindOnePassword:
		return reference, nil
	default:
		return nil, secretprovider.NewError(secretprovider.CodeInvalidReference)
	}
}

func (p startFleetProviders) Fetch(ctx context.Context, name string, reference secretprovider.Reference) (secretprovider.Result, error) {
	return p.registry.FetchReference(ctx, name, reference)
}

// readFleetFile opens the file one time and reads a regular file of a limited
// size. The non-blocking open returns at once for a pipe.
func readFleetFile(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // the operator sets this path
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	tooLarge := fmt.Errorf("must be a regular file, not larger than %d bytes", maxFleetStartFileBytes)
	if !info.Mode().IsRegular() || info.Size() > maxFleetStartFileBytes {
		return nil, tooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFleetStartFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFleetStartFileBytes {
		return nil, tooLarge
	}
	return data, nil
}

// applyFleetOnStart applies the fleet file at path. An empty path does nothing.
// The caller must not open a listener before this function returns.
func applyFleetOnStart(ctx context.Context, srv *server.Server, path string) error {
	if path == "" {
		return nil
	}
	if err := loadFleetOnStart(ctx, srv, path); err != nil {
		err = fmt.Errorf("fleet.apply_on_start %s: %w", path, err)
		srv.Logger().Error("fleet load at start failed",
			"event", "fleet_reconcile", "outcome", "start_failed", "error", err.Error())
		return err
	}
	return nil
}

func loadFleetOnStart(ctx context.Context, srv *server.Server, path string) error {
	registry := srv.SecretProviderRegistry()
	providers := startFleetProviders{registry: registry}
	options := fleetconfig.LoadOptions{ImportProviders: providers}
	if registry != nil {
		options.Providers = registry
	}
	data, err := readFleetFile(path)
	if err != nil {
		return err
	}
	manifest, err := fleetconfig.Load(path, data, options)
	if err != nil {
		return err
	}
	for _, vault := range manifest.Vaults {
		for _, item := range vault.Imports {
			// The server input is for the master password, not for imports.
			if item.From == "stdin://" {
				return fmt.Errorf("import %q in vault %q: stdin:// is not available at server start", item.Name, vault.Name)
			}
		}
	}
	input := &cobra.Command{}
	input.SetContext(ctx)
	input.SetIn(strings.NewReader(""))
	return srv.ReconcileFleet(ctx, manifest, func(plan *fleetplan.Plan) ([]server.FleetImport, error) {
		resolved, err := resolveFleetImports(input, manifest, plan, providers)
		if err != nil {
			return nil, err
		}
		values := make([]server.FleetImport, len(resolved))
		for i, item := range resolved {
			values[i] = server.FleetImport{Vault: item.Vault, Name: item.Name, Value: item.Value}
		}
		return values, nil
	})
}
