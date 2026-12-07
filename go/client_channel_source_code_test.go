package operon_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	operon "github.com/operon-cloud/operon-sdk/go/v2"
)

func TestWorkstreamInteractionsResponseFindInteractionBySourceCode(t *testing.T) {
	const payload = `{
		"interactions": [
			{"id":"missing","status":"active"},
			{"id":"active","status":"active","sourceCode":" Alpha-1 "},
			{"id":"inactive","status":"inactive","sourceCode":"BETA-2"},
			{"id":"archived-first","status":"archived","sourceCode":"dup-3"},
			{"id":"archived-second","status":"archived","sourceCode":" DUP-3 "},
			{"id":"archived-distinct","status":"archived","sourceCode":"gamma-4"},
			{"id":"status-missing","sourceCode":"delta-5"},
			{"id":"future-status","status":"future","sourceCode":"epsilon-6"},
			{"id":"whitespace","status":"active","sourceCode":"   "},
			{"id":"empty","status":"active","sourceCode":""}
		]
	}`

	var response operon.WorkstreamInteractionsResponse
	require.NoError(t, json.Unmarshal([]byte(payload), &response))
	require.Equal(t, " Alpha-1 ", response.Interactions[1].SourceCode)
	require.Equal(t, "", response.Interactions[0].SourceCode)

	before := append([]operon.WorkstreamInteraction(nil), response.Interactions...)
	for _, tc := range []struct {
		query string
		id    string
	}{
		{query: "alpha-1", id: "active"},
		{query: " beta-2 ", id: "inactive"},
		{query: "DUP-3", id: "archived-first"},
		{query: "gamma-4", id: "archived-distinct"},
		{query: "delta-5", id: "status-missing"},
		{query: "EPSILON-6", id: "future-status"},
		{query: "", id: ""},
		{query: "   ", id: ""},
		{query: "unknown", id: ""},
	} {
		t.Run(tc.query, func(t *testing.T) {
			interaction := response.FindInteractionBySourceCode(tc.query)
			if tc.id == "" {
				require.Nil(t, interaction)
				return
			}
			require.NotNil(t, interaction)
			require.Equal(t, tc.id, interaction.ID)
		})
	}
	require.Equal(t, before, response.Interactions)
}

func TestWorkstreamInteractionsResponseFindInteractionBySourceCodeHandlesEmptyAndNilResponses(t *testing.T) {
	empty := &operon.WorkstreamInteractionsResponse{}
	require.Nil(t, empty.FindInteractionBySourceCode("alpha-1"))

	var nilResponse *operon.WorkstreamInteractionsResponse
	require.Nil(t, nilResponse.FindInteractionBySourceCode("alpha-1"))
}
