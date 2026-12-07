package operon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/operon-cloud/operon-sdk/go/v2/internal/auth"
	"github.com/operon-cloud/operon-sdk/go/v2/internal/catalog"
)

type sequenceAuthProvider struct {
	tokens []auth.Token
	next   int
}

func (p *sequenceAuthProvider) Token(context.Context) (auth.Token, error) {
	token := p.tokens[p.next]
	p.next++
	return token, nil
}

func (p *sequenceAuthProvider) ForceRefresh(ctx context.Context) (auth.Token, error) {
	return p.Token(ctx)
}

func TestClientCachedParticipantDID(t *testing.T) {
	var client Client
	require.Equal(t, "", client.cachedParticipantDID())
	client.participantDID = "did:example:participant"
	require.Equal(t, "did:example:participant", client.cachedParticipantDID())
}

func TestClientTokenReplacesCachedMetadata(t *testing.T) {
	provider := &sequenceAuthProvider{tokens: []auth.Token{
		{
			AccessToken:     "first-token",
			ParticipantDID:  "did:example:first",
			ParticipantID:   "participant-1",
			ParticipantName: "Participant One",
			WorkstreamID:    "workstream-1",
			CustomerID:      "customer-1",
			WorkspaceID:     "workspace-1",
			Email:           "first@example.test",
			Name:            "First User",
			TenantIDs:       []string{"tenant-1"},
			Roles:           []string{"role-1"},
			MemberID:        "member-1",
			SessionID:       "session-1",
			OrgID:           "org-1",
		},
		{AccessToken: "second-token"},
	}}
	client := &Client{tokens: provider}

	first, err := client.tokenValue(context.Background())
	require.NoError(t, err)
	require.Equal(t, "first-token", first)

	second, err := client.tokenValue(context.Background())
	require.NoError(t, err)
	require.Equal(t, "second-token", second)
	require.Empty(t, client.participantDID)
	require.Empty(t, client.participantID)
	require.Empty(t, client.participantName)
	require.Empty(t, client.workstreamID)
	require.Empty(t, client.customerID)
	require.Empty(t, client.workspaceID)
	require.Empty(t, client.email)
	require.Empty(t, client.name)
	require.Nil(t, client.tenantIDs)
	require.Nil(t, client.roles)
	require.Empty(t, client.memberID)
	require.Empty(t, client.sessionID)
	require.Empty(t, client.orgID)
}

func TestPopulateInteractionFieldsFillsFromRegistry(t *testing.T) {
	client := &Client{registry: catalog.NewRegistry()}
	client.registry.ReplaceInteractions([]catalog.Interaction{{
		ID:           "intr-1",
		WorkstreamID: "workstream-1",
		SourceDID:    "did:example:source",
		TargetDID:    "did:example:target",
	}})

	req := TransactionRequest{CorrelationID: "corr-1", InteractionID: "intr-1"}
	require.NoError(t, client.populateInteractionFields(context.Background(), &req))
	require.Equal(t, "workstream-1", req.WorkstreamID)
	require.Equal(t, "did:example:source", req.SourceDID)
	require.Equal(t, "did:example:target", req.TargetDID)
}

func TestPopulateInteractionFieldsMissingDIDs(t *testing.T) {
	client := &Client{registry: catalog.NewRegistry()}
	client.registry.ReplaceInteractions([]catalog.Interaction{{
		ID:           "intr-2",
		WorkstreamID: "workstream-2",
	}})

	req := TransactionRequest{CorrelationID: "corr-2", InteractionID: "intr-2"}
	err := client.populateInteractionFields(context.Background(), &req)
	require.Error(t, err)
}

func TestPopulateInteractionFieldsUsesParticipantFallback(t *testing.T) {
	client := &Client{registry: catalog.NewRegistry()}
	client.participantDID = "did:example:fallback"
	client.workstreamID = "wrk-fallback"

	req := TransactionRequest{CorrelationID: "corr-3"}
	require.NoError(t, client.populateInteractionFields(context.Background(), &req))
	require.Equal(t, "did:example:fallback", req.SourceDID)
	require.Equal(t, "wrk-fallback", req.WorkstreamID)
}

func TestPopulateInteractionFieldsUsesWorkstreamFallbackWhenInteractionMetadataMissing(t *testing.T) {
	client := &Client{registry: catalog.NewRegistry()}
	client.workstreamID = "wrk-fallback"
	client.registry.ReplaceInteractions([]catalog.Interaction{{
		ID:        "intr-3",
		SourceDID: "did:example:source",
		TargetDID: "did:example:target",
	}})

	req := TransactionRequest{CorrelationID: "corr-4", InteractionID: "intr-3"}
	require.NoError(t, client.populateInteractionFields(context.Background(), &req))
	require.Equal(t, "wrk-fallback", req.WorkstreamID)
	require.Equal(t, "did:example:source", req.SourceDID)
	require.Equal(t, "did:example:target", req.TargetDID)
}

func TestCloseSilentlyHandlesNil(t *testing.T) {
	closeSilently(nil)
}
