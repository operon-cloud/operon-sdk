package operon

import "context"

// SubmitMovement records a case movement in the credential's workstream by default.
func (c *Client) SubmitMovement(ctx context.Context, req MovementRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return c.workflowFor(workstreamID...).reportMovement(ctx, req)
}

// SubmitAssignment records an assignee set or clear event.
func (c *Client) SubmitAssignment(ctx context.Context, req AssignmentRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return c.workflowFor(workstreamID...).reportAssignment(ctx, req)
}

// SubmitDecision records a decision from the source system.
func (c *Client) SubmitDecision(ctx context.Context, req DecisionRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return c.workflowFor(workstreamID...).reportDecision(ctx, req)
}

// GetObservationReceipt returns the current status of a submitted observation.
func (c *Client) GetObservationReceipt(ctx context.Context, receiptID string, workstreamID ...string) (*ObservationReceipt, error) {
	return c.workflowFor(workstreamID...).GetReceipt(ctx, receiptID)
}

// GetObservationConfiguration returns the workstream's capture settings and source vocabulary.
func (c *Client) GetObservationConfiguration(ctx context.Context, workstreamID ...string) (*ObservationConfiguration, error) {
	cfg, err := c.workflowFor(workstreamID...).GetConfiguration(ctx)
	if err != nil {
		return nil, err
	}
	// The v2 configuration endpoint succeeds only for Observation-mode workstreams.
	return &ObservationConfiguration{
		WorkstreamID: cfg.WorkstreamID, OperationMode: "observation", Capabilities: cfg.Capabilities,
		States: cfg.States, Systems: cfg.Systems, MovementReasons: cfg.MovementReasons,
		DecisionTypes: cfg.DecisionTypes, DecisionReasons: cfg.DecisionReasons,
	}, nil
}
