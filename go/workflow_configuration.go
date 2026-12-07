package operon

import (
	"context"
	"net/http"
)

// WorkstreamConfiguration contains the name, capture settings, and catalogs for a Workstream.
type WorkstreamConfiguration struct {
	WorkstreamID    string                          `json:"workstreamId"`
	Name            string                          `json:"name"`
	Capabilities    ObservationCapabilities         `json:"capabilities"`
	States          []ObservationCatalogEntry       `json:"states"`
	Systems         []ObservationSystemCatalogEntry `json:"systems"`
	MovementReasons []ObservationCatalogEntry       `json:"movementReasons"`
	DecisionTypes   []ObservationCatalogEntry       `json:"decisionTypes"`
	DecisionReasons []ObservationCatalogEntry       `json:"decisionReasons"`
	Resources       []ObservationResource           `json:"resources"`
}

// StatesForSystem resolves a System's State IDs against this configuration's state catalog.
// It preserves mapping order, skips unknown State IDs, and returns nil when no states are mapped.
func (c *WorkstreamConfiguration) StatesForSystem(systemID string) []ObservationCatalogEntry {
	if c == nil {
		return nil
	}
	catalog := ObservationConfiguration{States: c.States, Systems: c.Systems}
	return catalog.StatesForSystem(systemID)
}

// GetConfiguration returns the capture settings and catalogs for the credential's Workstream.
func (c *WorkstreamClient) GetConfiguration(ctx context.Context) (*WorkstreamConfiguration, error) {
	return workstreamRequest[WorkstreamConfiguration](ctx, c, http.MethodGet, "configuration", nil)
}
