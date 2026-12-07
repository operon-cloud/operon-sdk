package operon

import "context"

// CreateCase reports one opening movement with optional name:value case tags.
// Publication creates the case for a new correlation ID. For an existing case,
// it records the movement and adds any new tags. A receipt acknowledges submission.
func (ws *WorkstreamClient) CreateCase(ctx context.Context, opening Movement, tags []string) (*Receipt, error) {
	return ws.ReportMovement(ctx, opening, tags...)
}
