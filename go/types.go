package operon

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	AlgorithmEd25519 = "EdDSA"
	AlgorithmES256   = "ES256"
	AlgorithmES256K  = "ES256K"
)

// ROIClassification describes how an interaction affects ROI metrics.
type ROIClassification string

const (
	ROIClassificationBaseline  ROIClassification = "baseline"
	ROIClassificationIncrement ROIClassification = "increment"
	ROIClassificationSavings   ROIClassification = "savings"
)

// InteractionType describes whether an interaction represents work or movement.
type InteractionType string

const (
	InteractionTypeTouch      InteractionType = "touch"
	InteractionTypeMovement   InteractionType = "movement"
	InteractionTypeTransition InteractionType = "transition"
	InteractionTypeTransfer   InteractionType = "transfer"
)

// InteractionActor describes the agent responsible for an interaction.
type InteractionActor string

const (
	InteractionActorHuman  InteractionActor = "human"
	InteractionActorAI     InteractionActor = "ai"
	InteractionActorHybrid InteractionActor = "hybrid"
	InteractionActorNonAI  InteractionActor = "non-ai"
)

// Signature captures the digital signature metadata required by the Operon client API.
type Signature struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
	KeyID     string `json:"keyId,omitempty"`
}

// Transaction mirrors the persisted domain entity returned by TrustOperon services.
type Transaction struct {
	ID                          string            `json:"id"`
	CorrelationID               string            `json:"correlationId"`
	WorkstreamID                string            `json:"workstreamId"`
	WorkstreamName              string            `json:"workstreamName,omitempty"`
	CustomerID                  string            `json:"customerId,omitempty"`
	WorkspaceID                 string            `json:"workspaceId,omitempty"`
	InteractionID               string            `json:"interactionId"`
	Timestamp                   time.Time         `json:"timestamp"`
	SourceDID                   string            `json:"sourceDid"`
	TargetDID                   string            `json:"targetDid"`
	State                       string            `json:"state,omitempty"`
	StateID                     string            `json:"stateId,omitempty"`
	StateLabel                  string            `json:"stateLabel,omitempty"`
	ROIClassification           ROIClassification `json:"roiClassification,omitempty"`
	ROICostIncrement            int               `json:"roiCostIncrement,omitempty"`
	ROITimeIncrement            int               `json:"roiTimeIncrement,omitempty"`
	ROICostSavings              int               `json:"roiCostSavings,omitempty"`
	ROITimeSavings              int               `json:"roiTimeSavings,omitempty"`
	ActiveTimeSeconds           *int              `json:"activeTimeSeconds,omitempty"`
	ROIBaseCost                 int               `json:"roiBaseCost,omitempty"`
	ROIBaseTime                 int               `json:"roiBaseTime,omitempty"`
	ROICostSaving               int               `json:"roiCostSaving,omitempty"`
	ROITimeSaving               int               `json:"roiTimeSaving,omitempty"`
	Signature                   Signature         `json:"signature"`
	Label                       string            `json:"label,omitempty"`
	Tags                        []string          `json:"tags,omitempty"`
	PayloadHash                 string            `json:"payloadHash"`
	ActorExternalID             string            `json:"actorExternalId,omitempty"`
	ActorExternalDisplayName    string            `json:"actorExternalDisplayName,omitempty"`
	ActorExternalSource         string            `json:"actorExternalSource,omitempty"`
	AssigneeExternalID          string            `json:"assigneeExternalId,omitempty"`
	AssigneeExternalDisplayName string            `json:"assigneeExternalDisplayName,omitempty"`
	AssigneeExternalSource      string            `json:"assigneeExternalSource,omitempty"`
	Status                      string            `json:"status"`
	HCSTopicID                  string            `json:"hcsTopicId,omitempty"`
	HCSSequenceNumber           int64             `json:"hcsSequenceNumber,omitempty"`
	HCSConsensusTimestamp       string            `json:"hcsConsensusTimestamp,omitempty"`
	HCSTransactionID            string            `json:"hcsTransactionId,omitempty"`
	HCSRunningHash              string            `json:"hcsRunningHash,omitempty"`
	CreatedAt                   time.Time         `json:"createdAt"`
	UpdatedAt                   time.Time         `json:"updatedAt"`
	CreatedBy                   string            `json:"createdBy,omitempty"`
	UpdatedBy                   string            `json:"updatedBy,omitempty"`
	Version                     int               `json:"version,omitempty"`
}

// TransactionRequest captures the payload submitted by SDK callers.
type TransactionRequest struct {
	CorrelationID               string            `json:"correlationId"`
	WorkstreamID                string            `json:"workstreamId,omitempty"`
	InteractionID               string            `json:"interactionId"`
	Timestamp                   time.Time         `json:"timestamp,omitempty"`
	SourceDID                   string            `json:"sourceDid,omitempty"`
	TargetDID                   string            `json:"targetDid,omitempty"`
	ROIClassification           ROIClassification `json:"roiClassification,omitempty"`
	ROICost                     int               `json:"roiCost,omitempty"`
	ROITime                     int               `json:"roiTime,omitempty"`
	ActiveTimeSeconds           *int              `json:"activeTimeSeconds,omitempty"`
	State                       string            `json:"state,omitempty"`
	StateID                     string            `json:"stateId,omitempty"`
	StateLabel                  string            `json:"stateLabel,omitempty"`
	ROIBaseCost                 int               `json:"roiBaseCost,omitempty"`
	ROIBaseTime                 int               `json:"roiBaseTime,omitempty"`
	ROICostSaving               int               `json:"roiCostSaving,omitempty"`
	ROITimeSaving               int               `json:"roiTimeSaving,omitempty"`
	Signature                   Signature         `json:"signature"`
	Label                       string            `json:"label,omitempty"`
	Tags                        []string          `json:"tags,omitempty"`
	Payload                     []byte            `json:"-"`
	PayloadHash                 string            `json:"payloadHash,omitempty"`
	ActorExternalID             string            `json:"actorExternalId,omitempty"`
	ActorExternalDisplayName    string            `json:"actorExternalDisplayName,omitempty"`
	ActorExternalSource         string            `json:"actorExternalSource,omitempty"`
	AssigneeExternalID          string            `json:"assigneeExternalId,omitempty"`
	AssigneeExternalDisplayName string            `json:"assigneeExternalDisplayName,omitempty"`
	AssigneeExternalSource      string            `json:"assigneeExternalSource,omitempty"`
	CustomerID                  string            `json:"customerId,omitempty"`
	WorkspaceID                 string            `json:"workspaceId,omitempty"`
	CreatedBy                   string            `json:"createdBy,omitempty"`
}

type InteractionSummary struct {
	ID                  string
	WorkstreamID        string
	WorkstreamName      string
	Name                string
	Description         string
	Status              string
	SourceParticipantID string
	TargetParticipantID string
	SourceDID           string
	TargetDID           string
	Type                InteractionType
	Actor               InteractionActor
	States              []string
	ROIClassification   ROIClassification
	ROICost             int
	ROITime             int
}

type ParticipantSummary struct {
	ID             string
	DID            string
	Name           string
	Status         string
	CustomerID     string
	WorkstreamID   string
	WorkstreamName string
	StateIDs       []string
}

// Workstream captures workstream configuration details returned by the client API.
type Workstream struct {
	ID             string            `json:"id"`
	CreatedAt      time.Time         `json:"createdAt,omitempty"`
	UpdatedAt      time.Time         `json:"updatedAt,omitempty"`
	CreatedBy      string            `json:"createdBy,omitempty"`
	UpdatedBy      string            `json:"updatedBy,omitempty"`
	Version        int               `json:"version,omitempty"`
	CustomerID     string            `json:"customerId,omitempty"`
	WorkspaceID    string            `json:"workspaceId,omitempty"`
	Name           string            `json:"name,omitempty"`
	Description    string            `json:"description,omitempty"`
	Mode           WorkstreamMode    `json:"mode,omitempty"`
	Type           WorkstreamType    `json:"type,omitempty"`
	Status         WorkstreamStatus  `json:"status,omitempty"`
	States         []WorkstreamState `json:"states,omitempty"`
	DefaultStateID string            `json:"defaultStateId,omitempty"`
	InteractionIDs []string          `json:"interactionIds,omitempty"`
	HCSTestTopicID string            `json:"hcsTestTopicId,omitempty"`
	HCSLiveTopicID string            `json:"hcsLiveTopicId,omitempty"`
}

// WorkstreamState represents a user-managed transaction state within a workstream.
type WorkstreamState struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Status        string `json:"status,omitempty"`
	SourceCode    string `json:"sourceCode,omitempty"`
	SLAClockStart bool   `json:"slaClockStart,omitempty"`
	SLAClockStop  bool   `json:"slaClockStop,omitempty"`
}

// FindState returns the state whose ID matches the supplied value.
func (w *Workstream) FindState(id string) *WorkstreamState {
	return w.findStateBy(id, func(state WorkstreamState) string {
		return state.ID
	})
}

// FindStateByName returns the first state whose name matches the supplied value.
func (w *Workstream) FindStateByName(name string) *WorkstreamState {
	return w.findStateBy(name, func(state WorkstreamState) string {
		return state.Name
	})
}

// FindStateBySourceCode returns the state whose upstream source code matches the supplied value.
func (w *Workstream) FindStateBySourceCode(sourceCode string) *WorkstreamState {
	return w.findStateBy(sourceCode, func(state WorkstreamState) string {
		return state.SourceCode
	})
}

// DefaultState returns the configured default state, or nil when the default ID is blank or missing.
func (w *Workstream) DefaultState() *WorkstreamState {
	if w == nil {
		return nil
	}
	return w.FindState(w.DefaultStateID)
}

// ActiveStates returns active states in Workstream order.
func (w *Workstream) ActiveStates() []WorkstreamState {
	if w == nil {
		return nil
	}

	active := make([]WorkstreamState, 0, len(w.States))
	for _, state := range w.States {
		if strings.EqualFold(strings.TrimSpace(state.Status), WorkstreamStateStatusActive) {
			active = append(active, state)
		}
	}
	return active
}

func (w *Workstream) findStateBy(value string, selector func(WorkstreamState) string) *WorkstreamState {
	if w == nil {
		return nil
	}

	needle := strings.TrimSpace(value)
	if needle == "" {
		return nil
	}

	for i := range w.States {
		if strings.EqualFold(strings.TrimSpace(selector(w.States[i])), needle) {
			return &w.States[i]
		}
	}
	return nil
}

// WorkstreamStatus describes the lifecycle status of a workstream.
type WorkstreamStatus string

const (
	WorkstreamStatusDraft    WorkstreamStatus = "draft"
	WorkstreamStatusActive   WorkstreamStatus = "active"
	WorkstreamStatusInactive WorkstreamStatus = "inactive"
	WorkstreamStatusArchived WorkstreamStatus = "archived"
)

// WorkstreamMode captures whether a workstream is enabled.
type WorkstreamMode string

const (
	WorkstreamModeOff WorkstreamMode = "off"
	WorkstreamModeOn  WorkstreamMode = "on"
)

// WorkstreamType mirrors workspace classifications for clarity.
type WorkstreamType string

const (
	WorkstreamTypeInternal   WorkstreamType = "internal"
	WorkstreamTypeProduction WorkstreamType = "production"
)

const (
	WorkstreamStateStatusActive   = "active"
	WorkstreamStateStatusInactive = "inactive"
)

// transactionSubmission mirrors the JSON payload expected by the client API for transaction creation.
type transactionSubmission struct {
	CorrelationID               string            `json:"correlationId"`
	WorkstreamID                string            `json:"workstreamId"`
	InteractionID               string            `json:"interactionId"`
	Timestamp                   string            `json:"timestamp"`
	SourceDID                   string            `json:"sourceDid"`
	TargetDID                   string            `json:"targetDid"`
	ROIClassification           ROIClassification `json:"roiClassification,omitempty"`
	ROICost                     int               `json:"roiCost,omitempty"`
	ROITime                     int               `json:"roiTime,omitempty"`
	ActiveTimeSeconds           *int              `json:"activeTimeSeconds,omitempty"`
	State                       string            `json:"state,omitempty"`
	StateID                     string            `json:"stateId,omitempty"`
	StateLabel                  string            `json:"stateLabel,omitempty"`
	ROIBaseCost                 int               `json:"roiBaseCost,omitempty"`
	ROIBaseTime                 int               `json:"roiBaseTime,omitempty"`
	ROICostSaving               int               `json:"roiCostSaving,omitempty"`
	ROITimeSaving               int               `json:"roiTimeSaving,omitempty"`
	Signature                   Signature         `json:"signature"`
	PayloadHash                 string            `json:"payloadHash"`
	Label                       string            `json:"label,omitempty"`
	Tags                        []string          `json:"tags,omitempty"`
	ActorExternalID             string            `json:"actorExternalId,omitempty"`
	ActorExternalDisplayName    string            `json:"actorExternalDisplayName,omitempty"`
	ActorExternalSource         string            `json:"actorExternalSource,omitempty"`
	AssigneeExternalID          string            `json:"assigneeExternalId,omitempty"`
	AssigneeExternalDisplayName string            `json:"assigneeExternalDisplayName,omitempty"`
	AssigneeExternalSource      string            `json:"assigneeExternalSource,omitempty"`
	CustomerID                  string            `json:"customerId,omitempty"`
	WorkspaceID                 string            `json:"workspaceId,omitempty"`
	CreatedBy                   string            `json:"createdBy,omitempty"`
}

// ValidateForSubmit verifies the client-side invariants for a TransactionRequest prior to submission.
func (r TransactionRequest) ValidateForSubmit() error {
	if strings.TrimSpace(r.CorrelationID) == "" {
		return errors.New("CorrelationID is required")
	}
	if strings.TrimSpace(r.WorkstreamID) == "" {
		return errors.New("WorkstreamID is required")
	}
	if strings.TrimSpace(r.InteractionID) == "" {
		return errors.New("InteractionID is required")
	}
	if strings.TrimSpace(r.SourceDID) == "" {
		return errors.New("SourceDID is required")
	}
	if !strings.HasPrefix(strings.TrimSpace(r.SourceDID), "did:") {
		return errors.New("SourceDID must be a valid DID")
	}
	if strings.TrimSpace(r.TargetDID) == "" {
		return errors.New("TargetDID is required")
	}
	if !strings.HasPrefix(strings.TrimSpace(r.TargetDID), "did:") {
		return errors.New("TargetDID must be a valid DID")
	}
	if len(r.Payload) == 0 && strings.TrimSpace(r.PayloadHash) == "" {
		return errors.New("payload bytes or payload hash is required")
	}
	if strings.TrimSpace(r.Signature.Algorithm) == "" {
		return errors.New("Signature algorithm is required")
	}
	if strings.TrimSpace(r.Signature.Value) == "" {
		return errors.New("Signature value is required")
	}
	if r.ROIClassification != "" {
		if !isROIClassification(r.ROIClassification) {
			return fmt.Errorf("ROIClassification must be one of baseline, increment, savings")
		}
	}
	if r.ActiveTimeSeconds != nil && *r.ActiveTimeSeconds < 0 {
		return errors.New("ActiveTimeSeconds cannot be negative")
	}
	if r.ROIBaseCost < 0 {
		return errors.New("ROIBaseCost cannot be negative")
	}
	if r.ROIBaseTime < 0 {
		return errors.New("ROIBaseTime cannot be negative")
	}
	if r.ROICostSaving < 0 {
		return errors.New("ROICostSaving cannot be negative")
	}
	if r.ROITimeSaving < 0 {
		return errors.New("ROITimeSaving cannot be negative")
	}
	if strings.TrimSpace(r.ActorExternalSource) == "" &&
		(strings.TrimSpace(r.ActorExternalID) != "" || strings.TrimSpace(r.ActorExternalDisplayName) != "") {
		return errors.New("ActorExternalSource is required when ActorExternalID or ActorExternalDisplayName is set")
	}
	if strings.TrimSpace(r.AssigneeExternalSource) == "" &&
		(strings.TrimSpace(r.AssigneeExternalID) != "" || strings.TrimSpace(r.AssigneeExternalDisplayName) != "") {
		return errors.New("AssigneeExternalSource is required when AssigneeExternalID or AssigneeExternalDisplayName is set")
	}
	return nil
}

func (r *TransactionRequest) resolvePayload() (encoded string, hash string, err error) {
	if len(r.Payload) > 0 {
		encoded = base64.StdEncoding.EncodeToString(r.Payload)
		sum := sha256.Sum256(r.Payload)
		hash = base64.RawURLEncoding.EncodeToString(sum[:])
		if strings.TrimSpace(r.PayloadHash) != "" && !strings.EqualFold(r.PayloadHash, hash) {
			return "", "", fmt.Errorf("provided payload hash does not match payload content: expected %s got %s", hash, r.PayloadHash)
		}
		return encoded, hash, nil
	}

	hash = strings.TrimSpace(r.PayloadHash)
	if hash == "" {
		return "", "", errors.New("payload bytes or payload hash is required")
	}
	if err := validatePayloadHashFormat(hash); err != nil {
		return "", "", err
	}
	return "", hash, nil
}

func validatePayloadHashFormat(hash string) error {
	if len(hash) != 43 {
		return fmt.Errorf("payload hash must be 43 characters, got %d", len(hash))
	}
	if _, err := base64.RawURLEncoding.DecodeString(hash); err != nil {
		return fmt.Errorf("payload hash must be base64url encoded: %w", err)
	}
	return nil
}

var signingAlgorithms = []string{
	AlgorithmEd25519,
	AlgorithmES256,
	AlgorithmES256K,
}

func isROIClassification(value ROIClassification) bool {
	switch value {
	case ROIClassificationBaseline, ROIClassificationIncrement, ROIClassificationSavings:
		return true
	default:
		return false
	}
}

func canonicalSigningAlgorithm(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", false
	}
	for _, candidate := range signingAlgorithms {
		if strings.EqualFold(trimmed, candidate) {
			return candidate, true
		}
	}
	return "", false
}

// MarshalJSON ensures timestamp zero values are omitted when serialising TransactionRequest (useful for tests/examples).
func (r TransactionRequest) MarshalJSON() ([]byte, error) {
	type Alias TransactionRequest
	aux := struct {
		Alias
		Timestamp string `json:"timestamp,omitempty"`
	}{Alias: Alias(r)}
	if !r.Timestamp.IsZero() {
		aux.Timestamp = r.Timestamp.Format(time.RFC3339Nano)
	}
	return json.Marshal(aux)
}
