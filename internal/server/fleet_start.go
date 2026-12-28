package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	vaultcrypto "github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/fleetconfig"
	"github.com/Infisical/agent-vault/internal/fleetplan"
	"github.com/Infisical/agent-vault/internal/secretprovider"
	"github.com/Infisical/agent-vault/internal/store"
)

const (
	// fleetStartActor is the actor of the load at server start. It is not a
	// user or an agent: it has no role, session or token.
	fleetStartActor = "system:fleet-apply-on-start"
	// fleetStartLock serializes the load between replicas.
	fleetStartLock = "fleet-apply-on-start"
)

// FleetImport is the resolved value of one credential import.
type FleetImport = fleetResolvedImport

// SecretProviderRegistry returns the attached registry, or nil.
func (s *Server) SecretProviderRegistry() *secretprovider.Registry { return s.secretProviders }

// ReconcileFleet applies manifest with the meaning of "config apply --yes": no
// adoption and no prune. It must run before Start. resolve returns the values
// for the imports that the plan creates or updates; ReconcileFleet wipes them.
//
// The load never creates or changes an agent with the instance owner role,
// because it has no owner that approves it.
func (s *Server) ReconcileFleet(ctx context.Context, manifest *fleetconfig.Manifest,
	resolve func(*fleetplan.Plan) ([]FleetImport, error)) error {
	unlock, err := s.store.LockVault(ctx, fleetStartLock)
	if err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer unlock()

	current, err := s.buildFleetState(ctx)
	if err != nil {
		return fmt.Errorf("read current state: %w", err)
	}
	plan, err := fleetplan.Build(manifest, current, fleetplan.Options{})
	if err != nil {
		return fmt.Errorf("plan: %w", err)
	}
	if plan.Blocked {
		blocked := make([]string, 0, len(plan.Prerequisites))
		for _, item := range plan.Prerequisites {
			blocked = append(blocked, item.Code+" "+describeFleetResource(item.Resource))
		}
		return fmt.Errorf("plan is blocked by unmet prerequisites: %s", strings.Join(blocked, "; "))
	}
	for _, operation := range plan.Operations {
		if operation.Resource.Kind != store.ManagedResourceAgent || operation.Action == fleetplan.ActionNoop ||
			operation.Action == fleetplan.ActionRetain {
			continue
		}
		if agent, ok := desiredAgent(manifest, operation.Resource.Name); ok && agent.Role == "owner" {
			return fmt.Errorf("agent %q: the load at server start cannot give the instance owner role; "+
				`an owner must run "config apply"`, agent.Name)
		}
	}

	values, err := resolve(plan)
	defer func() {
		for i := range values {
			vaultcrypto.WipeBytes(values[i].Value)
		}
	}()
	if err != nil {
		return err
	}
	imports, err := validateResolvedFleetImports(manifest, plan, values)
	if err != nil {
		return errors.New("credential imports are invalid")
	}
	_, failed, err := s.applyFleetPlan(ctx, &Actor{ID: fleetStartActor, Type: "system"}, manifest, imports, plan)
	if err != nil {
		return fmt.Errorf("apply %s: %w", describeFleetResource(failed), err)
	}
	return nil
}

func describeFleetResource(ref fleetplan.ResourceRef) string {
	if ref.Vault == "" {
		return fmt.Sprintf("%s %q", ref.Kind, ref.Name)
	}
	return fmt.Sprintf("%s %q in vault %q", ref.Kind, ref.Name, ref.Vault)
}
