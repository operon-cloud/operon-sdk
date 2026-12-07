package catalog

import "testing"

func TestRegistryStoresInteractionsAndParticipants(t *testing.T) {
	reg := NewRegistry()

	reg.ReplaceInteractions([]Interaction{{ID: "i1", WorkstreamID: "w1"}})
	stateIDs := []string{"state-1"}
	reg.ReplaceParticipants([]Participant{{ID: "p1", DID: "did:example:p1", StateIDs: stateIDs}})
	stateIDs[0] = "outside mutation"

	if _, ok := reg.Interaction("i1"); !ok {
		t.Fatal("expected interaction to exist")
	}
	if did, ok := reg.ParticipantDID("p1"); !ok || did != "did:example:p1" {
		t.Fatalf("unexpected participant lookup: %v %v", ok, did)
	}

	interactions := reg.Interactions()
	if len(interactions) != 1 {
		t.Fatalf("expected 1 interaction, got %d", len(interactions))
	}

	participants := reg.Participants()
	if len(participants) != 1 {
		t.Fatalf("expected 1 participant, got %d", len(participants))
	}
	if got := participants[0].StateIDs; len(got) != 1 || got[0] != "state-1" {
		t.Fatalf("unexpected participant state IDs: %v", got)
	}
	participants[0].StateIDs[0] = "snapshot mutation"
	if got := reg.Participants()[0].StateIDs[0]; got != "state-1" {
		t.Fatalf("participant snapshot altered cached state ID: %s", got)
	}
}
