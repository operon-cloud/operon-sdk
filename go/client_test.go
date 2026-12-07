package operon_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	operon "github.com/operon-cloud/operon-sdk/go/v2"
)

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type transactionSubmission struct {
	CorrelationID               string           `json:"correlationId"`
	WorkstreamID                string           `json:"workstreamId"`
	InteractionID               string           `json:"interactionId"`
	Timestamp                   string           `json:"timestamp"`
	SourceDID                   string           `json:"sourceDid"`
	TargetDID                   string           `json:"targetDid"`
	ROIBaseCost                 int              `json:"roiBaseCost,omitempty"`
	ROIBaseTime                 int              `json:"roiBaseTime,omitempty"`
	ROICostSaving               int              `json:"roiCostSaving,omitempty"`
	ROITimeSaving               int              `json:"roiTimeSaving,omitempty"`
	ActiveTimeSeconds           *int             `json:"activeTimeSeconds,omitempty"`
	StateID                     string           `json:"stateId,omitempty"`
	StateLabel                  string           `json:"stateLabel,omitempty"`
	PayloadHash                 string           `json:"payloadHash"`
	Signature                   operon.Signature `json:"signature"`
	Tags                        []string         `json:"tags,omitempty"`
	Label                       string           `json:"label,omitempty"`
	ActorExternalID             string           `json:"actorExternalId,omitempty"`
	ActorExternalDisplayName    string           `json:"actorExternalDisplayName,omitempty"`
	ActorExternalSource         string           `json:"actorExternalSource,omitempty"`
	AssigneeExternalID          string           `json:"assigneeExternalId,omitempty"`
	AssigneeExternalDisplayName string           `json:"assigneeExternalDisplayName,omitempty"`
	AssigneeExternalSource      string           `json:"assigneeExternalSource,omitempty"`
	CustomerID                  string           `json:"customerId,omitempty"`
	WorkspaceID                 string           `json:"workspaceId,omitempty"`
	CreatedBy                   string           `json:"createdBy,omitempty"`
}

type handlerErrorRecorder struct {
	mu       sync.Mutex
	messages []string
}

func (r *handlerErrorRecorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = append(r.messages, fmt.Sprintf(format, args...))
}

func (r *handlerErrorRecorder) Messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.messages...)
}

func newTestClient(t *testing.T, handler http.HandlerFunc, cfg operon.Config) (*operon.Client, func()) {
	t.Helper()

	srv := httptest.NewServer(handler)

	if cfg.BaseURL == "" {
		cfg.BaseURL = srv.URL
	}
	if cfg.TokenURL == "" && cfg.TokenProvider == nil {
		cfg.TokenURL = srv.URL + "/token"
	}
	if cfg.TokenProvider == nil {
		if cfg.ClientID == "" {
			cfg.ClientID = "test-client"
		}
		if cfg.ClientSecret == "" {
			cfg.ClientSecret = "test-secret"
		}
	}

	client, err := operon.NewClient(cfg)
	require.NoError(t, err)

	cleanup := func() {
		require.NoError(t, client.Close())
		srv.Close()
	}

	return client, cleanup
}

type rotatingTokenProvider struct {
	tokens []operon.Token
	err    error
	calls  atomic.Int32
}

func (p *rotatingTokenProvider) Token(context.Context) (operon.Token, error) {
	if p.err != nil {
		return operon.Token{}, p.err
	}
	if len(p.tokens) == 0 {
		return operon.Token{}, fmt.Errorf("no tokens configured")
	}
	call := int(p.calls.Add(1)) - 1
	if call >= len(p.tokens) {
		call = len(p.tokens) - 1
	}
	return p.tokens[call], nil
}

func TestClientSubmitTransactionWithInjectedTokenProvider(t *testing.T) {
	const expectedPayloadHash = "5Ey7mEjo3icoAm3OeSxC9NnHDMssNzq8a7E211ECfpg"
	payload := []byte(`{"event":"submitted"}`)
	token := newTokenWithClaims(map[string]any{
		"participant_did": "did:example:source",
		"workstream_id":   "wstr-injected",
		"customer_id":     "cust-1",
		"workspace_id":    "wksp-1",
	})
	provider := &rotatingTokenProvider{tokens: []operon.Token{{
		AccessToken:    token,
		ExpiresAt:      time.Now().Add(time.Hour),
		ParticipantDID: "did:example:source",
		WorkstreamID:   "wstr-injected",
		CustomerID:     "cust-1",
		WorkspaceID:    "wksp-1",
	}}}

	var signAuth string
	var submitAuth string
	var captured transactionSubmission
	handlerErrors := &handlerErrorRecorder{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			handlerErrors.Errorf("token endpoint should not be called in injected-token mode")
			http.Error(w, "unexpected token request", http.StatusInternalServerError)
		case "/v1/interactions":
			assert.Equal(handlerErrors, "Bearer "+token, r.Header.Get("Authorization"))
			payload := map[string]any{
				"data": []map[string]any{{
					"id":                  "intr-injected",
					"workstreamId":        "wstr-injected",
					"sourceParticipantId": "participant-src",
					"targetParticipantId": "participant-tgt",
				}},
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			assert.Equal(handlerErrors, "Bearer "+token, r.Header.Get("Authorization"))
			payload := map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source"},
					{"id": "participant-tgt", "did": "did:example:target"},
				},
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(payload))
		case "/v1/dids/self/sign":
			signAuth = r.Header.Get("Authorization")
			assert.Equal(handlerErrors, "Bearer "+token, signAuth)
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"signature": map[string]any{
					"algorithm": operon.AlgorithmEd25519,
					"value":     "injected-signature",
					"keyId":     "did:example:source#keys-1",
				},
			}))
		case "/v1/transactions":
			submitAuth = r.Header.Get("Authorization")
			assert.Equal(handlerErrors, "Bearer "+token, submitAuth)
			body, err := io.ReadAll(r.Body)
			if !assert.NoError(handlerErrors, err) {
				http.Error(w, "read request", http.StatusInternalServerError)
				return
			}
			var bodyMap map[string]any
			if !assert.NoError(handlerErrors, json.Unmarshal(body, &bodyMap)) {
				http.Error(w, "decode request", http.StatusInternalServerError)
				return
			}
			assert.NotContains(handlerErrors, bodyMap, "payloadData")
			assert.Contains(handlerErrors, bodyMap, "payloadHash")
			assert.Equal(handlerErrors, expectedPayloadHash, bodyMap["payloadHash"])
			assert.NotContains(handlerErrors, bodyMap, "sourceCode")
			assert.NotContains(handlerErrors, bodyMap, "interactionSourceCode")
			assert.NotContains(handlerErrors, bodyMap, "stateSourceCode")
			assert.NotContains(handlerErrors, bodyMap, "sourceResourceType")
			assert.NotContains(handlerErrors, bodyMap, "sourceResourceId")
			assert.NotContains(handlerErrors, bodyMap, "stateId")
			assert.NotContains(handlerErrors, bodyMap, "stateLabel")
			if !assert.NoError(handlerErrors, json.Unmarshal(body, &captured)) {
				http.Error(w, "decode transaction", http.StatusInternalServerError)
				return
			}

			now := time.Now().UTC()
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"id":            "txn-injected",
				"correlationId": captured.CorrelationID,
				"workstreamId":  captured.WorkstreamID,
				"interactionId": captured.InteractionID,
				"sourceDid":     captured.SourceDID,
				"targetDid":     captured.TargetDID,
				"signature":     captured.Signature,
				"payloadHash":   captured.PayloadHash,
				"status":        "received",
				"timestamp":     now,
				"createdAt":     now,
				"updatedAt":     now,
			}))
		default:
			handlerErrors.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "unexpected path", http.StatusNotFound)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{TokenProvider: provider})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	txn, err := client.SubmitTransaction(ctx, operon.TransactionRequest{
		CorrelationID: "corr-injected",
		InteractionID: "intr-injected",
		Payload:       payload,
	})
	require.Empty(t, handlerErrors.Messages())
	require.NoError(t, err)
	require.Equal(t, "txn-injected", txn.ID)
	require.Equal(t, "wstr-injected", captured.WorkstreamID)
	require.Equal(t, "did:example:source", captured.SourceDID)
	require.Equal(t, "did:example:target", captured.TargetDID)
	require.Equal(t, signAuth, submitAuth)
}

func TestClientSubmitTransactionUsesSameInjectedTokenForSignAndSubmit(t *testing.T) {
	const expectedPayloadHash = "I59Z7VXnN8dxR89VrQwbAwttfudIp0JpUvm4UtWpNeU"
	initialToken := operon.Token{
		AccessToken:    "initial-token",
		ParticipantDID: "did:example:source",
		WorkstreamID:   "wstr-injected",
	}
	referenceToken := operon.Token{
		AccessToken:    "reference-token",
		ParticipantDID: "did:example:source",
		WorkstreamID:   "wstr-injected",
	}
	operationToken := operon.Token{
		AccessToken:    "operation-token",
		ParticipantDID: "did:example:source",
		WorkstreamID:   "wstr-injected",
	}
	provider := &rotatingTokenProvider{tokens: []operon.Token{
		initialToken,
		referenceToken,
		operationToken,
		{
			AccessToken:    "unexpected-extra-token",
			ParticipantDID: "did:example:source",
			WorkstreamID:   "wstr-injected",
		},
	}}

	var signAuth string
	var submitAuth string
	handlerErrors := &handlerErrorRecorder{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/interactions":
			assert.Equal(handlerErrors, int32(2), provider.calls.Load())
			assert.Equal(handlerErrors, "Bearer "+referenceToken.AccessToken, r.Header.Get("Authorization"))
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"id":                  "intr-injected",
					"workstreamId":        "wstr-injected",
					"sourceParticipantId": "participant-src",
					"targetParticipantId": "participant-tgt",
				}},
			}))
		case "/v1/participants":
			assert.Equal(handlerErrors, int32(2), provider.calls.Load())
			assert.Equal(handlerErrors, "Bearer "+referenceToken.AccessToken, r.Header.Get("Authorization"))
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source"},
					{"id": "participant-tgt", "did": "did:example:target"},
				},
			}))
		case "/v1/dids/self/sign":
			assert.Equal(handlerErrors, int32(3), provider.calls.Load())
			signAuth = r.Header.Get("Authorization")
			assert.Equal(handlerErrors, "Bearer "+operationToken.AccessToken, signAuth)
			var body map[string]string
			if !assert.NoError(handlerErrors, json.NewDecoder(r.Body).Decode(&body)) {
				http.Error(w, "decode signing request", http.StatusInternalServerError)
				return
			}
			assert.Equal(handlerErrors, expectedPayloadHash, body["payloadHash"])
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"signature": map[string]any{
					"algorithm": operon.AlgorithmEd25519,
					"value":     "same-token-signature",
				},
			}))
		case "/v1/transactions":
			assert.Equal(handlerErrors, int32(3), provider.calls.Load())
			submitAuth = r.Header.Get("Authorization")
			assert.Equal(handlerErrors, "Bearer "+operationToken.AccessToken, submitAuth)
			var captured transactionSubmission
			if !assert.NoError(handlerErrors, json.NewDecoder(r.Body).Decode(&captured)) {
				http.Error(w, "decode transaction request", http.StatusInternalServerError)
				return
			}
			assert.Equal(handlerErrors, expectedPayloadHash, captured.PayloadHash)
			now := time.Now().UTC()
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"id":            "txn-same-token",
				"correlationId": captured.CorrelationID,
				"workstreamId":  captured.WorkstreamID,
				"interactionId": captured.InteractionID,
				"sourceDid":     captured.SourceDID,
				"targetDid":     captured.TargetDID,
				"signature":     captured.Signature,
				"payloadHash":   captured.PayloadHash,
				"status":        "received",
				"timestamp":     now,
				"createdAt":     now,
				"updatedAt":     now,
			}))
		default:
			handlerErrors.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "unexpected path", http.StatusNotFound)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{TokenProvider: provider})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	require.NoError(t, client.Init(ctx))
	require.Equal(t, int32(1), provider.calls.Load())

	interactions, err := client.Interactions(ctx)
	require.Empty(t, handlerErrors.Messages())
	require.NoError(t, err)
	require.Len(t, interactions, 1)
	require.Equal(t, int32(2), provider.calls.Load())

	_, err = client.SubmitTransaction(ctx, operon.TransactionRequest{
		CorrelationID: "corr-same-token",
		InteractionID: "intr-injected",
		Payload:       []byte("payload"),
	})
	require.Empty(t, handlerErrors.Messages())
	require.NoError(t, err)
	require.Equal(t, int32(3), provider.calls.Load())
	require.Equal(t, "Bearer "+operationToken.AccessToken, signAuth)
	require.Equal(t, "Bearer "+operationToken.AccessToken, submitAuth)
}

func TestClientSubmitTransactionRejectsMissingDIDOnCurrentOperationToken(t *testing.T) {
	provider := &rotatingTokenProvider{tokens: []operon.Token{
		{
			AccessToken:    "initial-token",
			ParticipantDID: "did:example:initial",
			WorkstreamID:   "wstr-injected",
		},
		{
			AccessToken:    "reference-token",
			ParticipantDID: "did:example:reference",
			WorkstreamID:   "wstr-injected",
		},
		{
			AccessToken:  "operation-token-without-did",
			WorkstreamID: "wstr-injected",
		},
	}}
	var signCalls atomic.Int32
	var submitCalls atomic.Int32
	handlerErrors := &handlerErrorRecorder{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/interactions":
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"id":                  "intr-current-token",
					"workstreamId":        "wstr-injected",
					"sourceParticipantId": "participant-src",
					"targetParticipantId": "participant-tgt",
				}},
			}))
		case "/v1/participants":
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source"},
					{"id": "participant-tgt", "did": "did:example:target"},
				},
			}))
		case "/v1/dids/self/sign":
			signCalls.Add(1)
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
				"signature": map[string]any{
					"algorithm": operon.AlgorithmEd25519,
					"value":     "unexpected-signature",
				},
			}))
		case "/v1/transactions":
			submitCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
		default:
			handlerErrors.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "unexpected path", http.StatusNotFound)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{TokenProvider: provider})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := client.SubmitTransaction(ctx, operon.TransactionRequest{
		CorrelationID: "corr-current-token",
		InteractionID: "intr-current-token",
		Payload:       []byte("payload"),
	})
	require.Empty(t, handlerErrors.Messages())
	require.ErrorContains(t, err, "participant DID unavailable on access token")
	require.Equal(t, int32(0), signCalls.Load())
	require.Equal(t, int32(0), submitCalls.Load())
}

func TestClientSubmitTransactionWithInjectedTokenRequiresParticipantDIDForSelfSigning(t *testing.T) {
	token := newTokenWithoutParticipantDID()
	provider := &rotatingTokenProvider{tokens: []operon.Token{{
		AccessToken:  token,
		ExpiresAt:    time.Now().Add(time.Hour),
		WorkstreamID: "wstr-injected",
	}}}
	var signCalls atomic.Int32
	var submitCalls atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/interactions":
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"id":                  "intr-injected",
					"workstreamId":        "wstr-injected",
					"sourceParticipantId": "participant-src",
					"targetParticipantId": "participant-tgt",
				}},
			}))
		case "/v1/participants":
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source"},
					{"id": "participant-tgt", "did": "did:example:target"},
				},
			}))
		case "/v1/dids/self/sign":
			signCalls.Add(1)
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"signature": map[string]any{
					"algorithm": operon.AlgorithmEd25519,
					"value":     "unexpected-signature",
				},
			}))
		case "/v1/transactions":
			submitCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{TokenProvider: provider})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := client.SubmitTransaction(ctx, operon.TransactionRequest{
		CorrelationID: "corr-missing-did",
		InteractionID: "intr-injected",
		Payload:       []byte("payload"),
	})
	require.Error(t, err)
	require.ErrorContains(t, err, "participant DID unavailable on access token")
	require.Equal(t, int32(0), signCalls.Load())
	require.Equal(t, int32(0), submitCalls.Load())
}

func TestClientSubmitTransactionWithSelfSigning(t *testing.T) {
	const expectedPayloadHash = "uU0nuZNNPgilLlLX2n2r-sSE7-N6U4DukIj3rOLvzek"
	var tokenCalls int32
	var captured transactionSubmission
	handlerErrors := &handlerErrorRecorder{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			atomic.AddInt32(&tokenCalls, 1)
			resp := tokenResponse{AccessToken: newToken("did:example:source"), TokenType: "Bearer", ExpiresIn: 3600}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			assert.Equal(handlerErrors, "Bearer "+newToken("did:example:source"), r.Header.Get("Authorization"))
			payload := map[string]any{
				"data": []map[string]any{
					{
						"id":                  "interaction-xyz",
						"workstreamId":        "channel-abc",
						"sourceParticipantId": "participant-src",
						"targetParticipantId": "participant-tgt",
					},
				},
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			payload := map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source"},
					{"id": "participant-tgt", "did": "did:example:target"},
				},
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(payload))
		case "/v1/dids/self/sign":
			assert.Equal(handlerErrors, http.MethodPost, r.Method)
			assert.Equal(handlerErrors, "Bearer "+newToken("did:example:source"), r.Header.Get("Authorization"))

			var requestBody map[string]string
			if !assert.NoError(handlerErrors, json.NewDecoder(r.Body).Decode(&requestBody)) {
				http.Error(w, "decode signing request", http.StatusInternalServerError)
				return
			}
			assert.Equal(handlerErrors, "SHA-256", requestBody["hashAlgorithm"])
			assert.Equal(handlerErrors, expectedPayloadHash, requestBody["payloadHash"])

			payload := map[string]any{
				"signature": map[string]any{
					"algorithm": "EdDSA",
					"value":     "c2lnbmF0dXJl",
					"keyId":     "did:example:source#keys-1",
				},
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(payload))
		case "/v1/transactions":
			assert.Equal(handlerErrors, http.MethodPost, r.Method)
			assert.Equal(handlerErrors, "application/json", r.Header.Get("Content-Type"))

			payloadBytes, err := io.ReadAll(r.Body)
			if !assert.NoError(handlerErrors, err) {
				http.Error(w, "read transaction request", http.StatusInternalServerError)
				return
			}

			var payloadMap map[string]any
			if !assert.NoError(handlerErrors, json.Unmarshal(payloadBytes, &payloadMap)) {
				http.Error(w, "decode transaction request", http.StatusInternalServerError)
				return
			}
			_, hasPayloadData := payloadMap["payloadData"]
			assert.False(handlerErrors, hasPayloadData, "payloadData must not be transmitted")
			assert.Contains(handlerErrors, payloadMap, "payloadHash")
			assert.Equal(handlerErrors, expectedPayloadHash, payloadMap["payloadHash"])

			if !assert.NoError(handlerErrors, json.Unmarshal(payloadBytes, &captured)) {
				http.Error(w, "decode captured transaction", http.StatusInternalServerError)
				return
			}

			now := time.Now().UTC()
			response := map[string]any{
				"id":            "txn-123",
				"correlationId": captured.CorrelationID,
				"workstreamId":  captured.WorkstreamID,
				"interactionId": captured.InteractionID,
				"sourceDid":     captured.SourceDID,
				"targetDid":     captured.TargetDID,
				"signature": map[string]any{
					"algorithm": captured.Signature.Algorithm,
					"value":     captured.Signature.Value,
					"keyId":     captured.Signature.KeyID,
				},
				"payloadHash": captured.PayloadHash,
				"status":      "received",
				"timestamp":   now,
				"createdAt":   now,
				"updatedAt":   now,
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(response))
		default:
			handlerErrors.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "unexpected path", http.StatusNotFound)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	req := operon.TransactionRequest{
		CorrelationID: "ext-001",
		InteractionID: "interaction-xyz",
		Payload:       []byte("hello world"),
		Tags:          []string{" env:demo ", ""},
	}
	activeTimeSeconds := 42
	req.ActiveTimeSeconds = &activeTimeSeconds

	txn, err := client.SubmitTransaction(ctx, req)
	require.Empty(t, handlerErrors.Messages())
	require.NoError(t, err)
	require.Equal(t, "txn-123", txn.ID)
	require.Equal(t, "received", txn.Status)
	require.Equal(t, "channel-abc", txn.WorkstreamID)
	require.Equal(t, "did:example:target", txn.TargetDID)
	require.Equal(t, []string{"env:demo"}, captured.Tags)
	require.NotNil(t, captured.ActiveTimeSeconds)
	require.Equal(t, 42, *captured.ActiveTimeSeconds)
	require.Equal(t, int32(1), atomic.LoadInt32(&tokenCalls))

	interactions, err := client.Interactions(ctx)
	require.NoError(t, err)
	require.Len(t, interactions, 1)
	require.Equal(t, "did:example:source", interactions[0].SourceDID)
	require.Equal(t, "did:example:target", interactions[0].TargetDID)
}

func TestClientSubmitTransactionWithManualSignature(t *testing.T) {
	const expectedPayloadHash = "I59Z7VXnN8dxR89VrQwbAwttfudIp0JpUvm4UtWpNeU"
	handlerErrors := &handlerErrorRecorder{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:source"), TokenType: "Bearer", ExpiresIn: 3600}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			payload := map[string]any{
				"data": []map[string]any{
					{
						"id":                  "manual-interaction",
						"workstreamId":        "manual-channel",
						"sourceParticipantId": "participant-src",
						"targetParticipantId": "participant-tgt",
					},
				},
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			payload := map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source"},
					{"id": "participant-tgt", "did": "did:example:target"},
				},
			}
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(payload))
		case "/v1/transactions":
			bodyBytes, err := io.ReadAll(r.Body)
			if !assert.NoError(handlerErrors, err) {
				http.Error(w, "read transaction request", http.StatusInternalServerError)
				return
			}
			var bodyMap map[string]any
			if !assert.NoError(handlerErrors, json.Unmarshal(bodyBytes, &bodyMap)) {
				http.Error(w, "decode transaction request", http.StatusInternalServerError)
				return
			}
			assert.NotContains(handlerErrors, bodyMap, "sourceCode")
			assert.NotContains(handlerErrors, bodyMap, "interactionSourceCode")
			assert.NotContains(handlerErrors, bodyMap, "stateSourceCode")
			assert.Contains(handlerErrors, bodyMap, "payloadHash")
			assert.Equal(handlerErrors, expectedPayloadHash, bodyMap["payloadHash"])

			var body transactionSubmission
			if !assert.NoError(handlerErrors, json.Unmarshal(bodyBytes, &body)) {
				http.Error(w, "decode captured transaction", http.StatusInternalServerError)
				return
			}
			assert.Equal(handlerErrors, "manual-signature", body.Signature.Value)
			assert.Equal(handlerErrors, "stat-review", body.StateID)
			assert.Empty(handlerErrors, body.StateLabel)
			assert.Equal(handlerErrors, 15, body.ROIBaseCost)
			assert.Equal(handlerErrors, 7, body.ROIBaseTime)
			assert.Equal(handlerErrors, 4, body.ROICostSaving)
			assert.Equal(handlerErrors, 2, body.ROITimeSaving)
			assert.Equal(handlerErrors, "agent-42", body.ActorExternalID)
			assert.Equal(handlerErrors, "Agent Smith", body.ActorExternalDisplayName)
			assert.Equal(handlerErrors, "salesforce", body.ActorExternalSource)
			assert.Equal(handlerErrors, "owner-77", body.AssigneeExternalID)
			assert.Equal(handlerErrors, "Owner Jones", body.AssigneeExternalDisplayName)
			assert.Equal(handlerErrors, "salesforce", body.AssigneeExternalSource)
			assert.Equal(handlerErrors, "cust-1", body.CustomerID)
			assert.Equal(handlerErrors, "wksp-1", body.WorkspaceID)
			assert.Equal(handlerErrors, "user-1", body.CreatedBy)
			assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{"id": "txn-456", "status": "received", "correlationId": body.CorrelationID, "workstreamId": body.WorkstreamID, "interactionId": body.InteractionID, "sourceDid": body.SourceDID, "targetDid": body.TargetDID, "stateId": body.StateID, "stateLabel": "Review", "timestamp": time.Now(), "createdAt": time.Now(), "updatedAt": time.Now(), "signature": map[string]any{"algorithm": body.Signature.Algorithm, "value": body.Signature.Value}}))
		default:
			handlerErrors.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "unexpected path", http.StatusNotFound)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{DisableSelfSign: true})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	req := operon.TransactionRequest{
		CorrelationID: "ext-002",
		WorkstreamID:  "manual-channel",
		InteractionID: "manual-interaction",
		SourceDID:     "did:example:source",
		TargetDID:     "did:example:target",
		StateID:       "stat-review",
		Payload:       []byte("payload"),
		Signature: operon.Signature{
			Algorithm: operon.AlgorithmEd25519,
			Value:     "manual-signature",
			KeyID:     "did:example:source#keys-1",
		},
		ROIBaseCost:                 15,
		ROIBaseTime:                 7,
		ROICostSaving:               4,
		ROITimeSaving:               2,
		ActorExternalID:             "agent-42",
		ActorExternalDisplayName:    "Agent Smith",
		ActorExternalSource:         "salesforce",
		AssigneeExternalID:          "owner-77",
		AssigneeExternalDisplayName: "Owner Jones",
		AssigneeExternalSource:      "salesforce",
		CustomerID:                  "cust-1",
		WorkspaceID:                 "wksp-1",
		CreatedBy:                   "user-1",
	}

	txn, err := client.SubmitTransaction(ctx, req)
	require.Empty(t, handlerErrors.Messages())
	require.NoError(t, err)
	require.Equal(t, "txn-456", txn.ID)
	require.Equal(t, "stat-review", txn.StateID)
	require.Equal(t, "Review", txn.StateLabel)
}

func TestGenerateSignatureHeadersUsesDefaultAlgorithm(t *testing.T) {
	payload := []byte("demo-payload")
	digest := sha256.Sum256(payload)
	expectedHash := base64.RawURLEncoding.EncodeToString(digest[:])

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:source"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/dids/self/sign":
			require.Equal(t, http.MethodPost, r.Method)
			require.Equal(t, "Bearer "+newToken("did:example:source"), r.Header.Get("Authorization"))

			var requestBody map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&requestBody))
			require.Equal(t, expectedHash, requestBody["payloadHash"])
			require.Equal(t, "SHA-256", requestBody["hashAlgorithm"])
			require.Equal(t, operon.AlgorithmES256, requestBody["algorithm"])

			payload := map[string]any{
				"signature": map[string]any{
					"algorithm": operon.AlgorithmES256,
					"value":     "signed-value",
					"keyId":     "did:example:source#keys-1",
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{SigningAlgorithm: operon.AlgorithmES256})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	headers, err := client.GenerateSignatureHeaders(ctx, payload, "")
	require.NoError(t, err)
	require.Equal(t, "did:example:source", headers[operon.HeaderOperonDID])
	require.Equal(t, expectedHash, headers[operon.HeaderOperonPayloadHash])
	require.Equal(t, "signed-value", headers[operon.HeaderOperonSignature])
	require.Equal(t, operon.AlgorithmES256, headers[operon.HeaderOperonSignatureAlgo])
	require.Equal(t, "did:example:source#keys-1", headers[operon.HeaderOperonSignatureKey])
}

func TestGenerateSignatureHeadersOverridesAlgorithm(t *testing.T) {
	payload := "override-payload"
	digest := sha256.Sum256([]byte(payload))
	expectedHash := base64.RawURLEncoding.EncodeToString(digest[:])

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:source"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/dids/self/sign":
			var requestBody map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&requestBody))
			require.Equal(t, expectedHash, requestBody["payloadHash"])
			require.Equal(t, operon.AlgorithmES256K, requestBody["algorithm"])

			payload := map[string]any{
				"signature": map[string]any{
					"algorithm": operon.AlgorithmES256K,
					"value":     "override-signature",
					"keyId":     "",
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	headers, err := client.GenerateSignatureHeadersFromString(ctx, payload, operon.AlgorithmES256K)
	require.NoError(t, err)
	require.Equal(t, expectedHash, headers[operon.HeaderOperonPayloadHash])
	require.Equal(t, operon.AlgorithmES256K, headers[operon.HeaderOperonSignatureAlgo])
	require.Equal(t, "override-signature", headers[operon.HeaderOperonSignature])
	require.Equal(t, "did:example:source#keys-1", headers[operon.HeaderOperonSignatureKey])
}

func TestGenerateSignatureHeadersRequiresParticipantDID(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newTokenWithoutParticipantDID(), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/dids/self/sign":
			payload := map[string]any{
				"signature": map[string]any{
					"algorithm": operon.AlgorithmEd25519,
					"value":     "any",
					"keyId":     "",
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := client.GenerateSignatureHeaders(ctx, []byte("payload"), "")
	require.Error(t, err)
}

func TestGenerateSignatureHeadersRejectsMissingDIDOnCurrentOperationToken(t *testing.T) {
	provider := &rotatingTokenProvider{tokens: []operon.Token{
		{AccessToken: "initial-token", ParticipantDID: "did:example:initial"},
		{AccessToken: "operation-token-without-did"},
	}}
	var signCalls atomic.Int32
	handlerErrors := &handlerErrorRecorder{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/dids/self/sign" {
			handlerErrors.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		signCalls.Add(1)
		assert.NoError(handlerErrors, json.NewEncoder(w).Encode(map[string]any{
			"signature": map[string]any{
				"algorithm": operon.AlgorithmEd25519,
				"value":     "unexpected-signature",
			},
		}))
	})

	client, cleanup := newTestClient(t, handler, operon.Config{TokenProvider: provider})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := client.GenerateSignatureHeaders(ctx, []byte("payload"), "")
	require.Empty(t, handlerErrors.Messages())
	require.ErrorContains(t, err, "participant DID unavailable on access token")
	require.Equal(t, int32(0), signCalls.Load())
}

func TestValidateSignatureHeadersSuccess(t *testing.T) {
	payload := []byte(`{"demo":true}`)
	digest := sha256.Sum256(payload)
	expectedHash := base64.RawURLEncoding.EncodeToString(digest[:])

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:receiver"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case fmt.Sprintf("/v1/dids/%s/signature/verify", url.PathEscape("did:example:source")):
			require.Equal(t, http.MethodPost, r.Method)
			require.Equal(t, expectedHash, r.Header.Get(operon.HeaderOperonPayloadHash))
			require.Equal(t, "did:example:source", r.Header.Get(operon.HeaderOperonDID))
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.Equal(t, payload, body)

			respPayload := map[string]any{
				"status":      "VALID",
				"message":     "Signature verified successfully",
				"did":         "did:example:source",
				"payloadHash": expectedHash,
				"algorithm":   operon.AlgorithmES256,
				"keyId":       "did:example:source#keys-1",
			}
			require.NoError(t, json.NewEncoder(w).Encode(respPayload))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	headers := operon.OperonHeaders{
		operon.HeaderOperonDID:           "did:example:source",
		operon.HeaderOperonPayloadHash:   expectedHash,
		operon.HeaderOperonSignature:     "signed",
		operon.HeaderOperonSignatureKey:  "did:example:source#keys-1",
		operon.HeaderOperonSignatureAlgo: operon.AlgorithmES256,
	}

	result, err := client.ValidateSignatureHeaders(ctx, payload, headers)
	require.NoError(t, err)
	require.Equal(t, "VALID", result.Status)
	require.Equal(t, expectedHash, result.PayloadHash)
	require.Equal(t, operon.AlgorithmES256, result.Algorithm)
	require.Equal(t, "did:example:source#keys-1", result.KeyID)
}

func TestValidateSignatureHeadersRejectsHashMismatch(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:receiver"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case fmt.Sprintf("/v1/dids/%s/signature/verify", url.PathEscape("did:example:source")):
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	headers := operon.OperonHeaders{
		operon.HeaderOperonDID:           "did:example:source",
		operon.HeaderOperonPayloadHash:   "mismatched",
		operon.HeaderOperonSignature:     "signed",
		operon.HeaderOperonSignatureKey:  "did:example:source#keys-1",
		operon.HeaderOperonSignatureAlgo: operon.AlgorithmES256,
	}

	_, err := client.ValidateSignatureHeaders(ctx, []byte("payload"), headers)
	require.Error(t, err)
}

func TestValidateSignatureHeadersRequiresHeaders(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:receiver"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := client.ValidateSignatureHeaders(ctx, []byte("payload"), nil)
	require.Error(t, err)
}

func newTokenWithClaims(claims map[string]any) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body, err := json.Marshal(claims)
	if err != nil {
		panic(fmt.Sprintf("marshal claims: %v", err))
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return header + "." + payload + ".signature"
}

func newToken(participantDID string) string {
	return newTokenWithClaims(map[string]any{"participant_did": participantDID})
}

func newTokenWithoutParticipantDID() string {
	return newTokenWithClaims(map[string]any{"client_id": "demo"})
}

func TestClientParticipantsReturnsCopy(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:source"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			payload := map[string]any{
				"data": []map[string]any{
					{
						"id":                  "interaction-abc",
						"workstreamId":        "channel-abc",
						"sourceParticipantId": "participant-src",
						"targetParticipantId": "participant-tgt",
					},
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			payload := map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source", "stateIds": []string{"state-2", "state-1"}},
					{"id": "participant-tgt", "did": "did:example:target"},
					{"id": "participant-empty", "did": "did:example:empty", "stateIds": []string{}},
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	participants, err := client.Participants(ctx)
	require.NoError(t, err)
	expected := []operon.ParticipantSummary{
		{ID: "participant-src", DID: "did:example:source", StateIDs: []string{"state-2", "state-1"}},
		{ID: "participant-tgt", DID: "did:example:target"},
		{ID: "participant-empty", DID: "did:example:empty", StateIDs: []string{}},
	}
	require.ElementsMatch(t, expected, participants)

	for i := range participants {
		if participants[i].ID == "participant-src" {
			participants[i].DID = "tampered"
			participants[i].StateIDs[0] = "tampered"
		}
	}

	fresh, err := client.Participants(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, expected, fresh)
}

func TestReferenceFetchFailsWhenParticipantsFail(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:error"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			payload := map[string]any{
				"data": []map[string]any{
					{
						"id":                  "interaction-abc",
						"workstreamId":        "channel-abc",
						"sourceParticipantId": "participant-src",
						"targetParticipantId": "participant-tgt",
					},
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("oops"))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	require.NoError(t, client.Init(ctx))

	_, err := client.Participants(ctx)
	require.Error(t, err)
}

func TestSubmitTransactionAddsKeyIDWhenMissing(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:source"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			payload := map[string]any{
				"data": []map[string]any{
					{
						"id":                  "interaction-xyz",
						"workstreamId":        "channel-abc",
						"sourceParticipantId": "participant-src",
						"targetParticipantId": "participant-tgt",
					},
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			payload := map[string]any{
				"data": []map[string]any{
					{"id": "participant-src", "did": "did:example:source"},
					{"id": "participant-tgt", "did": "did:example:target"},
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/dids/self/sign":
			payload := map[string]any{
				"signature": map[string]any{
					"algorithm": "EdDSA",
					"value":     "c2ln",
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/transactions":
			var body transactionSubmission
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			require.Equal(t, "did:example:source#keys-1", body.Signature.KeyID)
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"id":            "txn-789",
				"status":        "received",
				"correlationId": body.CorrelationID,
				"workstreamId":  body.WorkstreamID,
				"interactionId": body.InteractionID,
				"sourceDid":     body.SourceDID,
				"targetDid":     body.TargetDID,
				"timestamp":     time.Now(),
				"createdAt":     time.Now(),
				"updatedAt":     time.Now(),
				"signature": map[string]any{
					"algorithm": body.Signature.Algorithm,
					"value":     body.Signature.Value,
					"keyId":     body.Signature.KeyID,
				},
			}))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	req := operon.TransactionRequest{
		CorrelationID: "ext-003",
		InteractionID: "interaction-xyz",
		Payload:       []byte("payload"),
	}

	txn, err := client.SubmitTransaction(ctx, req)
	require.NoError(t, err)
	require.Equal(t, "txn-789", txn.ID)
}

func TestSubmitTransactionValidatesInput(t *testing.T) {
	client, cleanup := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:source"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			payload := map[string]any{"data": []map[string]any{}}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			payload := map[string]any{"data": []map[string]any{}}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/transactions":
			t.Fatalf("transactions endpoint should not be reached")
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}), operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	req := operon.TransactionRequest{CorrelationID: "corr"}
	_, err := client.SubmitTransaction(ctx, req)
	require.Error(t, err)
}

func TestReferenceFetchFailsWhenInteractionDecodeFails(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:error"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			_, _ = w.Write([]byte("{"))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	require.NoError(t, client.Init(ctx))
	_, err := client.Interactions(ctx)
	require.Error(t, err)
}

func TestReferenceFetchFailsWhenParticipantDecodeFails(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:error"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			payload := map[string]any{
				"data": []map[string]any{
					{
						"id":                  "interaction-abc",
						"workstreamId":        "channel-abc",
						"sourceParticipantId": "participant-src",
						"targetParticipantId": "participant-tgt",
					},
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		case "/v1/participants":
			_, _ = w.Write([]byte("{"))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	require.NoError(t, client.Init(ctx))
	_, err := client.Participants(ctx)
	require.Error(t, err)
}

func TestReferenceFetchFailsWhenInteractionsFail(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			resp := tokenResponse{AccessToken: newToken("did:example:error"), TokenType: "Bearer", ExpiresIn: 3600}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		case "/v1/interactions":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("{\"message\":\"invalid\"}"))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	})

	client, cleanup := newTestClient(t, handler, operon.Config{})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	require.NoError(t, client.Init(ctx))
	_, err := client.Interactions(ctx)
	require.Error(t, err)
}
