# Interaction Source Code SDK Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Release all six Operon SDKs at `1.5.0` with an optional interaction `sourceCode` model field and a pure, state-parity lookup helper while leaving transaction JSON unchanged.

**Architecture:** Keep the Client API fetch surfaces unchanged and decode `sourceCode` into the existing public `WorkstreamInteraction` model in each language. Put lookup behavior on `WorkstreamInteractionsResponse`, except Node.js where the existing functional API pattern requires a package-root helper; every helper trims, compares case-insensitively, returns the first response-order match, ignores status, and performs no I/O. Integrate version, documentation, artifact verification, and publication only after all six language slices pass independently.

**Tech Stack:** Go 1.x and `testify`; Node.js 20+, TypeScript, Vitest, ESLint; Python 3.10+, Pydantic 2, pytest, black, isort, mypy; Java 17, Jackson, JUnit 5, Maven; .NET 8, System.Text.Json, xUnit; Rust 1.75+, serde, Cargo; Git and the existing npm, PyPI, Maven Central, NuGet, crates.io, and Go module release flow.

---

## Approved Contract

Implement [the approved functional scope](../specs/2026-08-20-interaction-source-code-sdk-functional-scope.md) exactly:

- JSON property: `sourceCode`.
- Public model: `WorkstreamInteraction` only, never `InteractionSummary` or any transaction request.
- Lookup: trim both sides, use the language's current state-helper case normalization, reject blank input and blank model values, return the first match, and ignore interaction status.
- Fetch behavior: use the already complete `WorkstreamInteractionsResponse` returned by Client API; the lookup helper must not fetch, cache, retry, mutate, or submit.
- Transaction wire contract: send only the resolved `interactionId`.
- Release: one coordinated minor version, `1.5.0`.
- Construction compatibility: retain the old Java constructor signature; disclose Go unkeyed-literal and Rust struct-literal considerations.

## File and Responsibility Map

| Slice | Production files | Focused tests | Existing fetch/transaction tests |
| --- | --- | --- | --- |
| Go | `go/client_channel.go` | `go/client_channel_source_code_test.go` | `go/client_channel_test.go`, `go/client_test.go`, `go/client_pat_test.go` |
| Node.js | `node/src/types.ts`, `node/src/workstreams.ts`, `node/src/index.ts`, `node/src/client.ts`, `node/src/pat.ts` | `node/test/workstream-interactions.test.ts` | `node/test/client.test.ts`, `node/test/pat-session.test.ts` |
| Python | `python/operon_sdk/models/__init__.py` | `python/operon_sdk/tests/test_workstream_interactions.py` | `python/operon_sdk/tests/test_client.py`, `python/operon_sdk/tests/test_pat_session.py` |
| Java | `java/src/main/java/cloud/operon/sdk/WorkstreamInteraction.java`, `java/src/main/java/cloud/operon/sdk/WorkstreamInteractionsResponse.java` | `java/src/test/java/cloud/operon/sdk/WorkstreamInteractionsResponseTest.java` | `java/src/test/java/cloud/operon/sdk/OperonClientTest.java`, `java/src/test/java/cloud/operon/sdk/PatHelpersTest.java` |
| .NET | `dotnet/Operon.Sdk/Models/WorkstreamInteraction.cs`, `dotnet/Operon.Sdk/Models/WorkstreamInteractionsResponse.cs` | `dotnet/Operon.Sdk.Tests/WorkstreamInteractionsResponseTests.cs` | `dotnet/Operon.Sdk.Tests/OperonClientTests.cs`, `dotnet/Operon.Sdk.Tests/PatHelpersTests.cs` |
| Rust | `rust/operon-sdk/src/models/mod.rs` | `rust/operon-sdk/tests/workstream_interactions.rs` | `rust/operon-sdk/tests/client.rs`, `rust/operon-sdk/tests/pat.rs` |
| Release metadata | six version sources plus Node/Rust locks | existing version/package checks | `README.md`, all language READMEs, `CHANGELOG.md` |

Do not refactor unrelated model, transport, authentication, registry, or state-helper code.

### Task 1: Add Go interaction source-code decoding and lookup

**Files:**
- Create: `go/client_channel_source_code_test.go`
- Modify: `go/client_channel.go:17-47`
- Modify: `go/client_channel_test.go:16-63,135-176`
- Modify: `go/client_test.go:198-205,687-695`
- Modify: `go/client_pat_test.go:97-105`

- [ ] **Step 1: Write the failing focused model and lookup tests**

Create `go/client_channel_source_code_test.go`:

```go
package operon_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	operon "github.com/operon-cloud/operon-sdk/go"
)

func TestWorkstreamInteractionSourceCodeDecodeAndLookup(t *testing.T) {
	var response operon.WorkstreamInteractionsResponse
	require.NoError(t, json.Unmarshal([]byte(`{
		"interactions": [
			{"id":"missing","workstreamId":"wstr-1","status":"active"},
			{"id":"active","workstreamId":"wstr-1","status":"active","sourceCode":"ACTIVE"},
			{"id":"first","workstreamId":"wstr-1","status":"inactive","sourceCode":" CLAIM_RECEIVED "},
			{"id":"duplicate","workstreamId":"wstr-1","status":"archived","sourceCode":"claim_received"},
			{"id":"archived","workstreamId":"wstr-1","status":"archived","sourceCode":"ARCHIVED"},
			{"id":"status-missing","workstreamId":"wstr-1","sourceCode":"NO_STATUS"},
			{"id":"future","workstreamId":"wstr-1","status":"future-status","sourceCode":"FUTURE"},
			{"id":"blank","workstreamId":"wstr-1","sourceCode":"   "},
			{"id":"empty","workstreamId":"wstr-1","sourceCode":""}
		],
		"totalCount": 9,
		"page": 1,
		"pageSize": 9,
		"hasMore": false
	}`), &response))

	require.Empty(t, response.Interactions[0].SourceCode)
	require.Equal(t, " CLAIM_RECEIVED ", response.Interactions[2].SourceCode)

	before, err := json.Marshal(response)
	require.NoError(t, err)
	require.Same(t, &response.Interactions[2], response.FindInteractionBySourceCode(" claim_received "))
	require.Equal(t, "active", response.FindInteractionBySourceCode("active").ID)
	require.Equal(t, "archived", response.FindInteractionBySourceCode("archived").ID)
	require.Equal(t, "status-missing", response.FindInteractionBySourceCode("no_status").ID)
	require.Equal(t, "future", response.FindInteractionBySourceCode("future").ID)
	require.Nil(t, response.FindInteractionBySourceCode(""))
	require.Nil(t, response.FindInteractionBySourceCode("   "))
	require.Nil(t, response.FindInteractionBySourceCode("empty"))
	require.Nil(t, response.FindInteractionBySourceCode("unknown"))
	after, err := json.Marshal(response)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestWorkstreamInteractionSourceCodeLookupHandlesNilResponse(t *testing.T) {
	var response *operon.WorkstreamInteractionsResponse
	require.Nil(t, response.FindInteractionBySourceCode("CLAIM_RECEIVED"))
}
```

- [ ] **Step 2: Make existing transport and transaction tests express the contract**

In both interaction catalog handlers in `go/client_channel_test.go`, add
`SourceCode: "CLAIM_RECEIVED"`. In
`TestClientGetWorkstreamInteractionsUsesTokenWorkstream` and
`TestFetchWorkstreamInteractionsUsesPATClaim` add:

```go
require.Equal(t, "CLAIM_RECEIVED", resp.Interactions[0].SourceCode)
require.Same(t, &resp.Interactions[0], resp.FindInteractionBySourceCode(" claim_received "))
```

After every existing Go transaction assertion that `sourceCode` is absent, add
the same assertion for `interactionSourceCode`, preserving the local map name:

```go
assert.NotContains(handlerErrors, bodyMap, "interactionSourceCode")
assert.NotContains(handlerErrors, body, "interactionSourceCode")
```

Use the first form in both `client_test.go` locations and the second form in
`client_pat_test.go`.

- [ ] **Step 3: Run the focused Go tests and confirm the red state**

Run:

```bash
cd go
go test . -run 'TestWorkstreamInteractionSourceCode|TestClientGetWorkstreamInteractions|TestFetchWorkstreamInteractions' -count=1
```

Expected: compilation fails because `WorkstreamInteraction.SourceCode` and `FindInteractionBySourceCode` do not exist.

- [ ] **Step 4: Add the Go model field and pure response helper**

In `go/client_channel.go` add the field immediately after `Status`:

```go
SourceCode string `json:"sourceCode,omitempty"`
```

Add after `WorkstreamInteractionsResponse`:

```go
// FindInteractionBySourceCode returns the first interaction whose configured source code
// matches the supplied value after trimming and case-insensitive comparison.
func (r *WorkstreamInteractionsResponse) FindInteractionBySourceCode(sourceCode string) *WorkstreamInteraction {
	if r == nil {
		return nil
	}

	needle := strings.TrimSpace(sourceCode)
	if needle == "" {
		return nil
	}

	for i := range r.Interactions {
		candidate := strings.TrimSpace(r.Interactions[i].SourceCode)
		if candidate != "" && strings.EqualFold(candidate, needle) {
			return &r.Interactions[i]
		}
	}
	return nil
}
```

Reuse the existing `strings` import; do not add a new normalization package or client method.

- [ ] **Step 5: Format and run the Go slice**

Run:

```bash
cd go
gofmt -w client_channel.go client_channel_source_code_test.go client_channel_test.go client_test.go client_pat_test.go
go test . -run 'TestWorkstreamInteractionSourceCode|TestClientGetWorkstreamInteractions|TestFetchWorkstreamInteractions|TestClientSubmitTransaction|TestSubmitTransactionWithPAT' -count=1
go test ./... -count=1
go vet ./...
test -z "$(gofmt -l .)"
```

Expected: all Go tests and vet pass; formatting prints nothing.

- [ ] **Step 6: Commit the Go slice**

```bash
git add go/client_channel.go go/client_channel_source_code_test.go \
  go/client_channel_test.go go/client_test.go go/client_pat_test.go
git commit -m "feat(go): add interaction source code lookup"
```

### Task 2: Add Node.js model, decoder, package-root helper, and tests

**Files:**
- Create: `node/test/workstream-interactions.test.ts`
- Modify: `node/src/types.ts:238-266`
- Modify: `node/src/workstreams.ts:1-98`
- Modify: `node/src/index.ts:36-65`
- Modify: `node/src/client.ts:847-873`
- Modify: `node/src/pat.ts:342-368`
- Modify: `node/test/client.test.ts:256-263,604-639`
- Modify: `node/test/pat-session.test.ts:73-81,123-148`

- [ ] **Step 1: Write the failing package-root helper tests**

Create `node/test/workstream-interactions.test.ts`:

```ts
import { describe, expect, test } from 'vitest';

import {
  findWorkstreamInteractionBySourceCode,
  type WorkstreamInteractionsResponse
} from '../src/index.js';

const response: WorkstreamInteractionsResponse = {
  interactions: [
    { id: 'missing', workstreamId: 'wstr-1', status: 'active' },
    { id: 'active', workstreamId: 'wstr-1', status: 'active', sourceCode: 'ACTIVE' },
    {
      id: 'first',
      workstreamId: 'wstr-1',
      status: 'inactive',
      sourceCode: ' CLAIM_RECEIVED '
    },
    {
      id: 'duplicate',
      workstreamId: 'wstr-1',
      status: 'archived',
      sourceCode: 'claim_received'
    },
    { id: 'archived', workstreamId: 'wstr-1', status: 'archived', sourceCode: 'ARCHIVED' },
    { id: 'status-missing', workstreamId: 'wstr-1', sourceCode: 'NO_STATUS' },
    { id: 'future', workstreamId: 'wstr-1', status: 'future-status', sourceCode: 'FUTURE' },
    { id: 'blank', workstreamId: 'wstr-1', sourceCode: '   ' },
    { id: 'empty', workstreamId: 'wstr-1', sourceCode: '' }
  ],
  totalCount: 9,
  page: 1,
  pageSize: 9,
  hasMore: false
};

describe('Workstream interaction source-code lookup', () => {
  test('returns the first normalized match without filtering on status', () => {
    const before = structuredClone(response);

    expect(findWorkstreamInteractionBySourceCode(response, ' claim_received ')?.id).toBe('first');
    expect(findWorkstreamInteractionBySourceCode(response, 'active')?.id).toBe('active');
    expect(findWorkstreamInteractionBySourceCode(response, 'archived')?.id).toBe('archived');
    expect(findWorkstreamInteractionBySourceCode(response, 'no_status')?.id).toBe('status-missing');
    expect(findWorkstreamInteractionBySourceCode(response, 'future')?.id).toBe('future');
    expect(response).toEqual(before);
  });

  test('returns undefined for absent responses and unusable values', () => {
    expect(findWorkstreamInteractionBySourceCode(undefined, 'CLAIM_RECEIVED')).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, '')).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, '   ')).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, 'empty')).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, 'unknown')).toBeUndefined();
    expect(
      findWorkstreamInteractionBySourceCode(
        { interactions: [], totalCount: 0, page: 0, pageSize: 0, hasMore: false },
        'CLAIM_RECEIVED'
      )
    ).toBeUndefined();
  });
});
```

- [ ] **Step 2: Extend existing Node fetch and wire-regression tests**

In the interaction fixture in `client.test.ts` add
`sourceCode: 'CLIENT-REVIEW'` and assert:

```ts
expect(response.interactions[0].sourceCode).toBe('CLIENT-REVIEW');
expect(
  findWorkstreamInteractionBySourceCode(response, ' client-review ')
).toBe(response.interactions[0]);
```

Import the package-root helper into that test. In the PAT fixture in
`pat-session.test.ts` add `sourceCode: 'PAT-REVIEW'` and assert:

```ts
expect(response.interactions[0].sourceCode).toBe('PAT-REVIEW');
expect(
  findWorkstreamInteractionBySourceCode(response, ' pat-review ')
).toBe(response.interactions[0]);
```

Import the helper there as well. In `client.test.ts`, immediately after the
existing `sourceCode` assertion add:

```ts
expect(transactionBody).not.toHaveProperty('interactionSourceCode');
```

In `pat-session.test.ts` add:

```ts
expect(body).not.toHaveProperty('interactionSourceCode');
```

- [ ] **Step 3: Run the focused Node tests and confirm the red state**

Run:

```bash
cd node
npm test -- --run test/workstream-interactions.test.ts test/client.test.ts test/pat-session.test.ts
```

Expected: TypeScript/Vitest fails because the interaction field and exported helper do not exist, and fetch decoding drops `sourceCode`.

- [ ] **Step 4: Implement the Node model, both decoders, helper, and root export**

In `node/src/types.ts` add after interaction `status`:

```ts
sourceCode?: string;
```

In `deserializeWorkstreamInteraction` in `node/src/client.ts` add:

```ts
sourceCode: asString(payload.sourceCode),
```

In the interaction mapping in `node/src/pat.ts` add:

```ts
sourceCode: asString(item.sourceCode),
```

In `node/src/workstreams.ts` import the interaction types:

```ts
import type {
  Workstream,
  WorkstreamInteraction,
  WorkstreamInteractionsResponse,
  WorkstreamState
} from './types.js';
```

Add:

```ts
export function findWorkstreamInteractionBySourceCode(
  response: WorkstreamInteractionsResponse | undefined,
  sourceCode: string
): WorkstreamInteraction | undefined {
  const needle = normalized(sourceCode);
  return needle
    ? response?.interactions.find(
        (interaction) => normalized(interaction.sourceCode) === needle
      )
    : undefined;
}
```

Add it to the existing `node/src/index.ts` workstream export block:

```ts
export {
  activeWorkstreamStates,
  defaultWorkstreamState,
  findWorkstreamInteractionBySourceCode,
  findWorkstreamState,
  findWorkstreamStateByName,
  findWorkstreamStateBySourceCode
} from './workstreams.js';
```

- [ ] **Step 5: Verify the Node slice**

Run:

```bash
cd node
npm test -- --run test/workstream-interactions.test.ts test/client.test.ts test/pat-session.test.ts
npm test
npm run lint
npm run build
```

Expected: focused and full tests pass, ESLint passes, and TypeScript emits the package successfully.

- [ ] **Step 6: Commit the Node slice**

```bash
git add node/src/types.ts node/src/workstreams.ts node/src/index.ts \
  node/src/client.ts node/src/pat.ts node/test/workstream-interactions.test.ts \
  node/test/client.test.ts node/test/pat-session.test.ts
git commit -m "feat(node): add interaction source code lookup"
```

### Task 3: Add Python interaction source-code parity

**Files:**

- Create: `python/operon_sdk/tests/test_workstream_interactions.py`
- Modify: `python/operon_sdk/models/__init__.py`
- Modify: `python/operon_sdk/tests/test_client.py`
- Modify: `python/operon_sdk/tests/test_pat_session.py`

- [ ] **Step 1: Write focused model and lookup tests**

Create `python/operon_sdk/tests/test_workstream_interactions.py`:

```python
from __future__ import annotations

from operon_sdk.models import WorkstreamInteractionsResponse


def response_fixture() -> WorkstreamInteractionsResponse:
    return WorkstreamInteractionsResponse.model_validate(
        {
            "interactions": [
                {"id": "without-source", "workstreamId": "wstr-1"},
                {
                    "id": "active",
                    "workstreamId": "wstr-1",
                    "status": "active",
                    "sourceCode": "ACTIVE",
                },
                {
                    "id": "review-first",
                    "workstreamId": "wstr-1",
                    "status": "inactive",
                    "sourceCode": "  REVIEW  ",
                },
                {
                    "id": "review-second",
                    "workstreamId": "wstr-1",
                    "status": "archived",
                    "sourceCode": "review",
                },
                {
                    "id": "archived",
                    "workstreamId": "wstr-1",
                    "status": "archived",
                    "sourceCode": "ARCHIVED",
                },
                {
                    "id": "status-missing",
                    "workstreamId": "wstr-1",
                    "sourceCode": "NO-STATUS",
                },
                {
                    "id": "future-status",
                    "workstreamId": "wstr-1",
                    "status": "future-value",
                    "sourceCode": "FUTURE",
                },
                {"id": "empty", "workstreamId": "wstr-1", "sourceCode": ""},
                {"id": "blank", "workstreamId": "wstr-1", "sourceCode": "   "},
            ]
        }
    )


def test_decodes_source_code_and_returns_first_normalized_match() -> None:
    response = response_fixture()

    assert response.interactions[0].source_code == ""
    assert response.interactions[2].source_code == "  REVIEW  "
    assert response.find_interaction_by_source_code(" review ") is response.interactions[2]


def test_lookup_ignores_status_and_does_not_mutate_response() -> None:
    response = response_fixture()
    before = response.model_dump()

    assert (
        response.find_interaction_by_source_code("active")
        is response.interactions[1]
    )
    assert response.find_interaction_by_source_code("archived") is response.interactions[4]
    assert response.find_interaction_by_source_code("no-status") is response.interactions[5]
    assert response.find_interaction_by_source_code("future") is response.interactions[6]
    assert response.model_dump() == before


def test_lookup_rejects_blank_and_returns_none_for_unknown_or_empty() -> None:
    response = response_fixture()
    empty = WorkstreamInteractionsResponse()

    assert response.find_interaction_by_source_code("") is None
    assert response.find_interaction_by_source_code("   ") is None
    assert response.find_interaction_by_source_code("empty") is None
    assert response.find_interaction_by_source_code("unknown") is None
    assert empty.find_interaction_by_source_code("review") is None
```

- [ ] **Step 2: Extend Python client, PAT, and wire-safety tests**

In `test_get_workstream_interactions_uses_token_workstream` in
`python/operon_sdk/tests/test_client.py`, add `"sourceCode": "CLAIM-REVIEW"` to
the returned interaction and assert:

```python
assert response.interactions[0].source_code == "CLAIM-REVIEW"
assert (
    response.find_interaction_by_source_code(" claim-review ")
    is response.interactions[0]
)
```

In `test_fetch_workstream_interactions_with_override` in
`python/operon_sdk/tests/test_pat_session.py`, add
`"sourceCode": "PAT-REVIEW"` and assert:

```python
assert response.interactions[0].source_code == "PAT-REVIEW"
assert (
    response.find_interaction_by_source_code(" pat-review ")
    is response.interactions[0]
)
```

Add `"interactionSourceCode"` to both transaction omitted-field sets. In
`test_submit_transaction_with_pat_forwards_state_without_source_fields` also
assert:

```python
assert "interactionSourceCode" not in body
```

- [ ] **Step 3: Run the focused Python tests and confirm the red state**

Run:

```bash
cd python/operon_sdk
python -m pytest tests/test_workstream_interactions.py \
  tests/test_client.py::test_get_workstream_interactions_uses_token_workstream \
  tests/test_pat_session.py::test_fetch_workstream_interactions_with_override
```

Expected: collection or assertions fail because `source_code` and
`find_interaction_by_source_code` do not exist yet.

- [ ] **Step 4: Implement the Python model and response helper**

In `WorkstreamInteraction`, add after `status`:

```python
source_code: str = Field(default="", alias="sourceCode")
```

In `WorkstreamInteractionsResponse`, add:

```python
def find_interaction_by_source_code(
    self, source_code: str
) -> Optional[WorkstreamInteraction]:
    needle = source_code.strip().casefold()
    if not needle:
        return None
    return next(
        (
            interaction
            for interaction in self.interactions
            if interaction.source_code.strip().casefold() == needle
        ),
        None,
    )
```

This deliberately searches the response as supplied, ignores `status`, returns
the first match, and preserves the source-code string exactly as received.

- [ ] **Step 5: Verify the Python slice**

Run:

```bash
cd python/operon_sdk
python -m pytest tests/test_workstream_interactions.py \
  tests/test_client.py::test_get_workstream_interactions_uses_token_workstream \
  tests/test_pat_session.py::test_fetch_workstream_interactions_with_override
python -m pytest
python -m black --check .
python -m isort --check-only .
python -m mypy .
```

Expected: focused and full tests pass; formatting, import ordering, and typing
checks pass.

- [ ] **Step 6: Commit the Python slice**

```bash
git add python/operon_sdk/models/__init__.py \
  python/operon_sdk/tests/test_workstream_interactions.py \
  python/operon_sdk/tests/test_client.py \
  python/operon_sdk/tests/test_pat_session.py
git commit -m "feat(python): add interaction source code lookup"
```

### Task 4: Add Java interaction source-code parity without breaking old constructor calls

**Files:**

- Create: `java/src/test/java/cloud/operon/sdk/WorkstreamInteractionsResponseTest.java`
- Modify: `java/src/main/java/cloud/operon/sdk/WorkstreamInteraction.java`
- Modify: `java/src/main/java/cloud/operon/sdk/WorkstreamInteractionsResponse.java`
- Modify: `java/src/test/java/cloud/operon/sdk/OperonClientTest.java`
- Modify: `java/src/test/java/cloud/operon/sdk/PatHelpersTest.java`

- [ ] **Step 1: Write focused Java decoding, lookup, and compatibility tests**

Create
`java/src/test/java/cloud/operon/sdk/WorkstreamInteractionsResponseTest.java`:

```java
package cloud.operon.sdk;

import cloud.operon.sdk.internal.Json;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WorkstreamInteractionsResponseTest {

    @Test
    void decodesSourceCodeAndReturnsFirstNormalizedMatchWithoutMutation() throws Exception {
        var response = Json.mapper().readValue("""
            {
              "interactions": [
                {"id":"without-source","workstreamId":"wstr-1"},
                {"id":"active","workstreamId":"wstr-1","status":"active","sourceCode":"ACTIVE"},
                {"id":"review-first","workstreamId":"wstr-1","status":"inactive","sourceCode":"  REVIEW  "},
                {"id":"review-second","workstreamId":"wstr-1","status":"archived","sourceCode":"review"},
                {"id":"archived","workstreamId":"wstr-1","status":"archived","sourceCode":"ARCHIVED"},
                {"id":"status-missing","workstreamId":"wstr-1","sourceCode":"NO-STATUS"},
                {"id":"future-status","workstreamId":"wstr-1","status":"future-value","sourceCode":"FUTURE"},
                {"id":"empty","workstreamId":"wstr-1","sourceCode":""},
                {"id":"blank","workstreamId":"wstr-1","sourceCode":"   "}
              ]
            }
            """, WorkstreamInteractionsResponse.class);
        var before = List.copyOf(response.interactions());

        assertEquals("  REVIEW  ", response.interactions().get(2).sourceCode());
        assertSame(
            response.interactions().get(2),
            response.findInteractionBySourceCode(" review ").orElseThrow()
        );
        assertSame(
            response.interactions().get(1),
            response.findInteractionBySourceCode("active").orElseThrow()
        );
        assertSame(
            response.interactions().get(4),
            response.findInteractionBySourceCode("archived").orElseThrow()
        );
        assertSame(
            response.interactions().get(5),
            response.findInteractionBySourceCode("no-status").orElseThrow()
        );
        assertSame(
            response.interactions().get(6),
            response.findInteractionBySourceCode("future").orElseThrow()
        );
        assertEquals(before, response.interactions());
        assertTrue(response.findInteractionBySourceCode("").isEmpty());
        assertTrue(response.findInteractionBySourceCode("   ").isEmpty());
        assertTrue(response.findInteractionBySourceCode("empty").isEmpty());
        assertTrue(response.findInteractionBySourceCode("unknown").isEmpty());
    }

    @Test
    void handlesNullCollectionsAndPreservesTheOldInteractionConstructor() {
        var response = new WorkstreamInteractionsResponse(null, 0, 0, 0, false);
        var interaction = new WorkstreamInteraction(
            "id", "wstr-1", null, null, null, null, null, null,
            List.of(), null, null, List.of(), null, null, null,
            List.of(), null, null, null
        );

        assertTrue(response.interactions().isEmpty());
        assertTrue(response.findInteractionBySourceCode("review").isEmpty());
        assertEquals("id", interaction.id());
        assertNull(interaction.sourceCode());
    }

    @Test
    void preservesSuppliedListCompatibilityAndSkipsNullEntriesDuringLookup() {
        var match = new WorkstreamInteraction(
            "match", "wstr-1", null, null, null, null, "REVIEW", null, null,
            List.of(), null, null, List.of(), null, null, null,
            List.of(), null, null, null
        );
        var supplied = new ArrayList<WorkstreamInteraction>();
        supplied.add(null);
        var response = new WorkstreamInteractionsResponse(supplied, 0, 0, 0, false);

        assertSame(supplied, response.interactions());
        supplied.add(match);
        assertSame(match, response.findInteractionBySourceCode(" review ").orElseThrow());
        response.interactions().clear();
        assertTrue(supplied.isEmpty());
    }
}
```

The 19-argument construction is a compile-time regression test for existing
Java callers. The mutable-list assertions preserve the response record's
pre-1.5 identity and mutability semantics, while the null entry verifies that
the new lookup helper remains null-safe without requiring a defensive copy.

- [ ] **Step 2: Extend Java client, PAT, and transaction-wire tests**

Add `"sourceCode":"CLIENT-REVIEW"` to `WorkstreamInteractionsHandler` in
`OperonClientTest`. In `workstreamEndpointsUseTokenScopedWorkstream` assert:

```java
assertEquals("CLIENT-REVIEW", interactions.interactions().get(0).sourceCode());
assertSame(
    interactions.interactions().get(0),
    interactions.findInteractionBySourceCode(" client-review ").orElseThrow()
);
```

Add `"sourceCode":"PAT-REVIEW"` to the interactions response configured in
`PatHelpersTest.setUp`. In
`fetchWorkstreamInteractionsResolvesWorkstreamFromPAT` assert:

```java
assertEquals("PAT-REVIEW", response.interactions().get(0).sourceCode());
assertSame(
    response.interactions().get(0),
    response.findInteractionBySourceCode(" pat-review ").orElseThrow()
);
```

In `OperonClientTest` add:

```java
assertTrue(!submission.has("interactionSourceCode"));
```

In the explicit PAT payload assertions add:

```java
assertTrue(!payload.has("interactionSourceCode"));
```

Also add `"sourceCode"` and `"interactionSourceCode"` to the field list in
`PatHelpersTest.assertTransactionOmissions`.

Add the `assertSame` static import to both existing test classes.

- [ ] **Step 3: Run the focused Java tests and confirm the red state**

Run:

```bash
cd java
mvn -q -Dtest=WorkstreamInteractionsResponseTest,OperonClientTest,PatHelpersTest test
```

Expected: compilation fails because the new record component and response
helper do not exist yet.

- [ ] **Step 4: Implement the Java record component and compatibility constructor**

Add `String sourceCode` immediately after `String status` in the
`WorkstreamInteraction` record header.

Inside the record body, add an overload with the old 19-argument signature:

```java
public WorkstreamInteraction(
    String id,
    String workstreamId,
    String workstreamName,
    String name,
    String description,
    String status,
    String sourceParticipantId,
    String targetParticipantId,
    List<String> workstreams,
    String type,
    String actor,
    List<String> states,
    String roiClassification,
    Integer roiCost,
    Integer roiTime,
    List<String> tags,
    Instant createdAt,
    Instant updatedAt,
    Integer version
) {
    this(
        id, workstreamId, workstreamName, name, description, status, null,
        sourceParticipantId, targetParticipantId, workstreams, type, actor,
        states, roiClassification, roiCost, roiTime, tags, createdAt, updatedAt,
        version
    );
}
```

This retains source compatibility for callers invoking the former canonical
constructor directly. The new canonical constructor exposes `sourceCode`.

- [ ] **Step 5: Implement the Java response helper**

Update imports in `WorkstreamInteractionsResponse.java`:

```java
import java.util.List;
import java.util.Locale;
import java.util.Optional;
```

Add inside the record:

```java
public WorkstreamInteractionsResponse {
    interactions = interactions == null ? List.of() : interactions;
}

public Optional<WorkstreamInteraction> findInteractionBySourceCode(String sourceCode) {
    var needle = normalized(sourceCode);
    if (needle.isEmpty()) {
        return Optional.empty();
    }
    return interactions.stream()
        .filter(interaction -> interaction != null)
        .filter(interaction -> normalized(interaction.sourceCode()).equals(needle))
        .findFirst();
}

private static String normalized(String value) {
    return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
}
```

Only a null interaction list is normalized. A non-null caller list is retained
by reference so existing identity, mutability, and null-element behavior remain
unchanged from releases before 1.5.0.

- [ ] **Step 6: Verify the Java slice**

Run:

```bash
cd java
mvn -q -Dtest=WorkstreamInteractionsResponseTest,OperonClientTest,PatHelpersTest test
mvn test
mvn package -DskipTests
```

Expected: focused and full tests pass and the JAR builds.
The focused response tests must also prove that caller-side and response-side
list mutations remain visible and that lookup skips null list entries.

- [ ] **Step 7: Commit the Java slice**

```bash
git add java/src/main/java/cloud/operon/sdk/WorkstreamInteraction.java \
  java/src/main/java/cloud/operon/sdk/WorkstreamInteractionsResponse.java \
  java/src/test/java/cloud/operon/sdk/WorkstreamInteractionsResponseTest.java \
  java/src/test/java/cloud/operon/sdk/OperonClientTest.java \
  java/src/test/java/cloud/operon/sdk/PatHelpersTest.java
git commit -m "feat(java): add interaction source code lookup"
```

### Task 5: Add .NET interaction source-code parity

**Files:**

- Create: `dotnet/Operon.Sdk.Tests/WorkstreamInteractionsResponseTests.cs`
- Modify: `dotnet/Operon.Sdk/Models/WorkstreamInteraction.cs`
- Modify: `dotnet/Operon.Sdk/Models/WorkstreamInteractionsResponse.cs`
- Modify: `dotnet/Operon.Sdk.Tests/OperonClientTests.cs`
- Modify: `dotnet/Operon.Sdk.Tests/PatHelpersTests.cs`

- [ ] **Step 1: Write focused .NET decoding and lookup tests**

Create `dotnet/Operon.Sdk.Tests/WorkstreamInteractionsResponseTests.cs`:

```csharp
using System.Linq;
using System.Text.Json;
using Operon.Sdk.Models;
using Xunit;

namespace Operon.Sdk.Tests;

public sealed class WorkstreamInteractionsResponseTests
{
    private static readonly JsonSerializerOptions JsonOptions =
        new(JsonSerializerDefaults.Web);

    [Fact]
    public void DecodesSourceCodeAndReturnsFirstNormalizedMatchWithoutMutation()
    {
        const string json = """
            {
              "interactions": [
                {"id":"without-source","workstreamId":"wstr-1"},
                {"id":"active","workstreamId":"wstr-1","status":"active","sourceCode":"ACTIVE"},
                {"id":"review-first","workstreamId":"wstr-1","status":"inactive","sourceCode":"  REVIEW  "},
                {"id":"review-second","workstreamId":"wstr-1","status":"archived","sourceCode":"review"},
                {"id":"archived","workstreamId":"wstr-1","status":"archived","sourceCode":"ARCHIVED"},
                {"id":"status-missing","workstreamId":"wstr-1","sourceCode":"NO-STATUS"},
                {"id":"future-status","workstreamId":"wstr-1","status":"future-value","sourceCode":"FUTURE"},
                {"id":"empty","workstreamId":"wstr-1","sourceCode":""},
                {"id":"blank","workstreamId":"wstr-1","sourceCode":"   "}
              ]
            }
            """;
        var response = JsonSerializer.Deserialize<WorkstreamInteractionsResponse>(
            json,
            JsonOptions)!;
        var before = response.Interactions.ToArray();

        Assert.Equal("  REVIEW  ", response.Interactions[2].SourceCode);
        Assert.Same(
            response.Interactions[2],
            response.FindInteractionBySourceCode(" review "));
        Assert.Same(
            response.Interactions[1],
            response.FindInteractionBySourceCode("active"));
        Assert.Same(
            response.Interactions[4],
            response.FindInteractionBySourceCode("archived"));
        Assert.Same(
            response.Interactions[5],
            response.FindInteractionBySourceCode("no-status"));
        Assert.Same(
            response.Interactions[6],
            response.FindInteractionBySourceCode("future"));
        Assert.Equal(before, response.Interactions);
        Assert.Null(response.FindInteractionBySourceCode(""));
        Assert.Null(response.FindInteractionBySourceCode("   "));
        Assert.Null(response.FindInteractionBySourceCode("empty"));
        Assert.Null(response.FindInteractionBySourceCode("unknown"));
    }

    [Fact]
    public void HandlesNullAndEmptyInteractionCollections()
    {
        var response = new WorkstreamInteractionsResponse
        {
            Interactions = null!
        };

        Assert.Null(response.FindInteractionBySourceCode("review"));
        Assert.Null(new WorkstreamInteractionsResponse()
            .FindInteractionBySourceCode("review"));
    }
}
```

- [ ] **Step 2: Extend .NET client, PAT, and transaction-wire tests**

In `GetWorkstreamInteractions_UsesTokenScopedWorkstream`, add
`sourceCode = "CLAIM-REVIEW"` to the returned anonymous interaction and assert:

```csharp
Assert.Equal("CLAIM-REVIEW", response.Interactions[0].SourceCode);
Assert.Same(
    response.Interactions[0],
    response.FindInteractionBySourceCode(" claim-review "));
```

In `FetchWorkstreamInteractionsAsync_UsesOverride`, add
`sourceCode = "PAT-REVIEW"` and assert:

```csharp
Assert.Equal("PAT-REVIEW", response.Interactions[0].SourceCode);
Assert.Same(
    response.Interactions[0],
    response.FindInteractionBySourceCode(" pat-review "));
```

Next to the existing `sourceCode` omission assertions for both transaction
paths, add:

```csharp
Assert.False(body.TryGetProperty("interactionSourceCode", out _));
```

- [ ] **Step 3: Run the focused .NET tests and confirm the red state**

Run:

```bash
cd dotnet
dotnet test Operon.Sdk.Tests/Operon.Sdk.Tests.csproj --filter \
  "FullyQualifiedName~WorkstreamInteractionsResponseTests|FullyQualifiedName~GetWorkstreamInteractions_UsesTokenScopedWorkstream|FullyQualifiedName~FetchWorkstreamInteractionsAsync_UsesOverride"
```

Expected: compilation fails because `SourceCode` and
`FindInteractionBySourceCode` do not exist yet.

- [ ] **Step 4: Implement the .NET model and response helper**

In `WorkstreamInteraction.cs` add after `Status`:

```csharp
public string? SourceCode { get; set; }
```

In `WorkstreamInteractionsResponse.cs` add:

```csharp
public WorkstreamInteraction? FindInteractionBySourceCode(string? sourceCode)
{
    var needle = sourceCode?.Trim();
    if (string.IsNullOrWhiteSpace(needle))
    {
        return null;
    }

    return (Interactions ?? Array.Empty<WorkstreamInteraction>())
        .FirstOrDefault(interaction =>
            interaction is not null &&
            string.Equals(
                interaction.SourceCode?.Trim(),
                needle,
                StringComparison.OrdinalIgnoreCase));
}
```

Make the existing alias loop null-safe:

```csharp
foreach (var item in (Interactions ?? Array.Empty<WorkstreamInteraction>())
    .Where(item => item is not null))
{
    item.NormalizeAliases();
}
```

- [ ] **Step 5: Verify the .NET slice**

Run:

```bash
cd dotnet
dotnet test Operon.Sdk.Tests/Operon.Sdk.Tests.csproj --filter \
  "FullyQualifiedName~WorkstreamInteractionsResponseTests|FullyQualifiedName~GetWorkstreamInteractions_UsesTokenScopedWorkstream|FullyQualifiedName~FetchWorkstreamInteractionsAsync_UsesOverride"
dotnet test Operon.Sdk.Tests/Operon.Sdk.Tests.csproj
dotnet pack Operon.Sdk/Operon.Sdk.csproj --no-restore
```

Expected: focused and full tests pass and a NuGet package is produced.

- [ ] **Step 6: Commit the .NET slice**

```bash
git add dotnet/Operon.Sdk/Models/WorkstreamInteraction.cs \
  dotnet/Operon.Sdk/Models/WorkstreamInteractionsResponse.cs \
  dotnet/Operon.Sdk.Tests/WorkstreamInteractionsResponseTests.cs \
  dotnet/Operon.Sdk.Tests/OperonClientTests.cs \
  dotnet/Operon.Sdk.Tests/PatHelpersTests.cs
git commit -m "feat(dotnet): add interaction source code lookup"
```

### Task 6: Add Rust interaction source-code parity

**Files:**

- Create: `rust/operon-sdk/tests/workstream_interactions.rs`
- Modify: `rust/operon-sdk/src/models/mod.rs`
- Modify: `rust/operon-sdk/tests/client.rs`
- Modify: `rust/operon-sdk/tests/pat.rs`

- [ ] **Step 1: Write focused Rust decoding and borrowed lookup tests**

Create `rust/operon-sdk/tests/workstream_interactions.rs`:

```rust
use operon_sdk::models::WorkstreamInteractionsResponse;

fn response_fixture() -> WorkstreamInteractionsResponse {
    serde_json::from_value(serde_json::json!({
        "interactions": [
            {"id": "without-source", "workstreamId": "wstr-1"},
            {
                "id": "active",
                "workstreamId": "wstr-1",
                "status": "active",
                "sourceCode": "ACTIVE"
            },
            {
                "id": "review-first",
                "workstreamId": "wstr-1",
                "status": "inactive",
                "sourceCode": "  REVIEW  "
            },
            {
                "id": "review-second",
                "workstreamId": "wstr-1",
                "status": "archived",
                "sourceCode": "review"
            },
            {
                "id": "archived",
                "workstreamId": "wstr-1",
                "status": "archived",
                "sourceCode": "ARCHIVED"
            },
            {
                "id": "status-missing",
                "workstreamId": "wstr-1",
                "sourceCode": "NO-STATUS"
            },
            {
                "id": "future-status",
                "workstreamId": "wstr-1",
                "status": "future-value",
                "sourceCode": "FUTURE"
            },
            {"id": "empty", "workstreamId": "wstr-1", "sourceCode": ""},
            {"id": "blank", "workstreamId": "wstr-1", "sourceCode": "   "}
        ]
    }))
    .unwrap()
}

#[test]
fn decodes_source_code_and_returns_first_normalized_match_without_mutation() {
    let response = response_fixture();
    let before = serde_json::to_value(&response).unwrap();

    assert_eq!(response.interactions[0].source_code, None);
    assert_eq!(
        response.interactions[2].source_code.as_deref(),
        Some("  REVIEW  ")
    );
    assert_eq!(
        response
            .find_interaction_by_source_code(" review ")
            .unwrap()
            .id,
        "review-first"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code("active")
            .unwrap()
            .id,
        "active"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code("archived")
            .unwrap()
            .id,
        "archived"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code("no-status")
            .unwrap()
            .id,
        "status-missing"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code("future")
            .unwrap()
            .id,
        "future-status"
    );
    assert_eq!(serde_json::to_value(&response).unwrap(), before);
}

#[test]
fn returns_none_for_blank_unknown_and_empty_responses() {
    let response = response_fixture();
    let empty: WorkstreamInteractionsResponse =
        serde_json::from_value(serde_json::json!({})).unwrap();

    assert!(response.find_interaction_by_source_code("").is_none());
    assert!(response.find_interaction_by_source_code("   ").is_none());
    assert!(response
        .find_interaction_by_source_code("empty")
        .is_none());
    assert!(response
        .find_interaction_by_source_code("unknown")
        .is_none());
    assert!(empty
        .find_interaction_by_source_code("review")
        .is_none());
}
```

- [ ] **Step 2: Extend Rust client, PAT, and transaction-wire tests**

In `workstream_dataset_methods_use_token_workstream` in
`rust/operon-sdk/tests/client.rs`, add `"sourceCode": "CLAIM-REVIEW"` to the
interaction response, then assert:

In `pat_helpers_validate_signature_and_fetch_workstream_interactions` in
`rust/operon-sdk/tests/pat.rs`, add `"sourceCode": "PAT-REVIEW"`.

Use these assertions in the client test:

```rust
assert_eq!(
    interactions.interactions[0].source_code.as_deref(),
    Some("CLAIM-REVIEW")
);
assert_eq!(
    interactions
        .find_interaction_by_source_code(" claim-review ")
        .unwrap()
        .id,
    "int-1"
);
```

Use these assertions in the PAT test:

```rust
assert_eq!(
    interactions.interactions[0].source_code.as_deref(),
    Some("PAT-REVIEW")
);
assert_eq!(
    interactions
        .find_interaction_by_source_code(" pat-review ")
        .unwrap()
        .id,
    "int-1"
);
```

Add `"interactionSourceCode"` next to `"sourceCode"` in the client transaction
absent-field array, and add:

```rust
assert!(body.get("interactionSourceCode").is_none());
```

to the PAT transaction body assertions.

- [ ] **Step 3: Run the focused Rust tests and confirm the red state**

Run:

```bash
cd rust/operon-sdk
cargo test --test workstream_interactions --test client --test pat
```

Expected: compilation fails because `source_code` and
`find_interaction_by_source_code` do not exist yet.

- [ ] **Step 4: Implement the Rust model and borrowed helper**

Add after `status` in `WorkstreamInteraction`:

```rust
#[serde(rename = "sourceCode", default, skip_serializing_if = "Option::is_none")]
pub source_code: Option<String>,
```

Add to the existing `impl WorkstreamInteractionsResponse`:

```rust
pub fn find_interaction_by_source_code(
    &self,
    source_code: &str,
) -> Option<&WorkstreamInteraction> {
    let needle = normalized(source_code);
    (!needle.is_empty())
        .then(|| {
            self.interactions.iter().find(|interaction| {
                normalized(interaction.source_code.as_deref().unwrap_or("")) == needle
            })
        })
        .flatten()
}
```

This reuses the same normalization function as state lookup and returns a
borrowed first match without cloning or mutating the response.

- [ ] **Step 5: Verify the Rust slice**

Run:

```bash
cd rust/operon-sdk
cargo fmt --check
cargo test --test workstream_interactions --test client --test pat
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo package --allow-dirty
```

Expected: formatting, focused tests, full tests, Clippy, and package assembly
all pass.

- [ ] **Step 6: Commit the Rust slice**

```bash
git add rust/operon-sdk/src/models/mod.rs \
  rust/operon-sdk/tests/workstream_interactions.rs \
  rust/operon-sdk/tests/client.rs rust/operon-sdk/tests/pat.rs
git commit -m "feat(rust): add interaction source code lookup"
```

### Task 7: Bump all coordinated package versions to 1.5.0

**Files:**

- Modify: `go/version/version_test.go`
- Modify: `go/version/version.go`
- Modify: `node/package.json`
- Modify: `node/package-lock.json`
- Modify: `python/operon_sdk/pyproject.toml`
- Modify: `java/pom.xml`
- Modify: `dotnet/Operon.Sdk/Operon.Sdk.csproj`
- Modify: `rust/operon-sdk/Cargo.toml`
- Modify: `rust/operon-sdk/Cargo.lock`

- [ ] **Step 1: Change the Go version expectation first and confirm it fails**

Change `go/version/version_test.go` to expect `v1.5.0`, then run:

```bash
cd go
go test ./version -count=1
```

Expected: the test reports that `String()` still returns `v1.4.2`.

- [ ] **Step 2: Set the coordinated version in every manifest**

Set these exact values:

| File | Required value |
| --- | --- |
| `go/version/version.go` | `buildVersion = "v1.5.0"` |
| `node/package.json` | top-level `"version": "1.5.0"` |
| `python/operon_sdk/pyproject.toml` | project `version = "1.5.0"` |
| `java/pom.xml` | project `<version>1.5.0</version>` |
| `dotnet/Operon.Sdk/Operon.Sdk.csproj` | `<Version>1.5.0</Version>` |
| `rust/operon-sdk/Cargo.toml` | package `version = "1.5.0"` |

- [ ] **Step 3: Refresh only the generated lockfile metadata**

Run:

```bash
cd node
npm install --package-lock-only --ignore-scripts

cd ../rust/operon-sdk
cargo check
```

Expected: `node/package-lock.json` has `1.5.0` in both root-package version
locations, and the `operon-sdk` package entry in `Cargo.lock` is `1.5.0`.
Dependency versions must not drift. Inspect that explicitly:

```bash
git diff -- node/package-lock.json rust/operon-sdk/Cargo.lock
```

- [ ] **Step 4: Verify all six version declarations**

Run:

```bash
cd go
go test ./version -count=1

cd ../node
test "$(node -p "require('./package.json').version")" = "1.5.0"
test "$(node -p "require('./package-lock.json').version")" = "1.5.0"
test "$(node -p "require('./package-lock.json').packages[''].version")" = "1.5.0"

cd ../python/operon_sdk
python -c 'import tomllib; assert tomllib.load(open("pyproject.toml", "rb"))["project"]["version"] == "1.5.0"'

cd ../../java
test "$(mvn help:evaluate -Dexpression=project.version -q -DforceStdout)" = "1.5.0"

cd ../dotnet
test "$(dotnet msbuild Operon.Sdk/Operon.Sdk.csproj -getProperty:Version -nologo)" = "1.5.0"

cd ../rust/operon-sdk
cargo metadata --no-deps --format-version 1 | \
  rg -q '"name":"operon-sdk","version":"1.5.0"'
```

Expected: every command exits zero.

- [ ] **Step 5: Commit the coordinated version bump**

```bash
git add go/version/version.go go/version/version_test.go \
  node/package.json node/package-lock.json \
  python/operon_sdk/pyproject.toml java/pom.xml \
  dotnet/Operon.Sdk/Operon.Sdk.csproj \
  rust/operon-sdk/Cargo.toml rust/operon-sdk/Cargo.lock
git commit -m "chore: prepare coordinated sdk v1.5.0 release"
```

### Task 8: Document the model enhancement and clone-safe integration pattern

**Files:**

- Modify: `README.md`
- Modify: `go/README.md`
- Modify: `node/README.md`
- Modify: `python/README.md`
- Modify: `python/operon_sdk/README.md`
- Modify: `java/README.md`
- Modify: `dotnet/README.md`
- Modify: `rust/README.md`
- Modify: `rust/operon-sdk/README.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Update root release and API-contract documentation**

Change the root coordinated version and all six installation examples from
`1.4.2` to `1.5.0`.

Add this public model/helper matrix to the root feature summary:

| SDK | Interaction model enhancement | Response lookup |
| --- | --- | --- |
| Go | `WorkstreamInteraction.SourceCode` | `FindInteractionBySourceCode` |
| Node.js | `WorkstreamInteraction.sourceCode` | `findWorkstreamInteractionBySourceCode` |
| Python | `WorkstreamInteraction.source_code` | `find_interaction_by_source_code` |
| Java | `WorkstreamInteraction.sourceCode()` | `findInteractionBySourceCode` |
| .NET | `WorkstreamInteraction.SourceCode` | `FindInteractionBySourceCode` |
| Rust | `WorkstreamInteraction::source_code` | `find_interaction_by_source_code` |

Immediately below it, state:

> Interaction `sourceCode` is stable Workstream configuration intended for
> integration lookup. The helper searches the complete interaction catalog
> returned by the fetch at that point in time, without filtering by status.
> Cloned Workstreams preserve configured source codes but receive new
> interaction IDs. Resolve the code to an interaction, then submit only its
> `interactionId`. Direct interaction-ID integrations remain supported, and
> Client API still validates Workstream membership and submission eligibility.

- [ ] **Step 2: Update all language installation versions and public API names**

Change install snippets to `1.5.0` in every language README. Add the exact
language-native model and helper names from the matrix above to each README.
Apply the same Python text to both `python/README.md` and
`python/operon_sdk/README.md`, and the same Rust text to both `rust/README.md`
and `rust/operon-sdk/README.md` because both pairs are published surfaces.

- [ ] **Step 3: Convert each language example to fetch, resolve, and submit**

Preserve the existing state example, but resolve the interaction before
building the transaction and replace the literal `int-review` with the resolved
ID.

For Go, add:

```go
catalog, err := client.GetWorkstreamInteractions(ctx)
if err != nil {
    log.Fatal(err)
}
interaction := catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
if interaction == nil {
    log.Fatal("interaction mapping not configured")
}
```

and use:

```go
InteractionID: interaction.ID,
```

For Node.js, export/import the new helper and add:

```ts
const catalog = await client.getWorkstreamInteractions();
const interaction = findWorkstreamInteractionBySourceCode(
  catalog,
  'CLAIM_REVIEWED'
);
if (!interaction) throw new Error('interaction mapping not configured');
```

then use `interactionId: interaction.id`. Reuse `catalog` for the existing
movement filter.

For Python, add:

```python
catalog = await client.get_workstream_interactions()
interaction = catalog.find_interaction_by_source_code("CLAIM_REVIEWED")
if interaction is None:
    raise RuntimeError("interaction mapping not configured")
```

then construct `TransactionRequest.new("case-123", interaction.id)` and reuse
`catalog` for the movement filter.

For Java, add:

```java
var catalog = client.getWorkstreamInteractions();
var interaction = catalog.findInteractionBySourceCode("CLAIM_REVIEWED")
    .orElseThrow(() ->
        new IllegalStateException("interaction mapping not configured"));
```

then use `.interactionId(interaction.id())` and reuse `catalog` for movement
filtering.

For .NET, add:

```csharp
var catalog = await client.GetWorkstreamInteractionsAsync();
var interaction = catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
    ?? throw new InvalidOperationException("interaction mapping not configured");
```

then use `InteractionId = interaction.Id` and reuse `catalog` for movement
filtering.

For Rust, add:

```rust
let catalog = client.get_workstream_interactions(None).await?;
let interaction = catalog
    .find_interaction_by_source_code("CLAIM_REVIEWED")
    .ok_or_else(|| OperonError::validation(
        "interaction mapping not configured"
    ))?;
```

then construct
`TransactionRequest::new("case-123", interaction.id.clone())?` and reuse
`catalog` for movement filtering.

Every language explanation must distinguish the two configured source-code
uses: resolve state `sourceCode` to `stateId` and interaction `sourceCode` to
`interactionId`. Neither source code belongs in transaction JSON. Also state
that successful lookup can still be rejected by Client API for status or
membership reasons. Include this operational guidance in every language README:

> Direct interaction-ID integration remains supported. The lookup does not
> cache IDs; callers choose when to fetch or refresh the catalog. Interaction
> source codes are intended to be stable integration configuration, but an
> administrator changing or clearing one can break code-based resolution.

- [ ] **Step 4: Add the exact v1.5.0 changelog entry**

Insert above `v1.4.2`:

```markdown
## v1.5.0 - 2026-08-21

### All SDKs

- Enhanced the public `WorkstreamInteraction` model with the optional
  interaction `sourceCode` returned by Client API.
- Added response-level interaction source-code lookup helpers in Go, Node.js,
  Python, Java, .NET, and Rust. Lookup trims surrounding whitespace, compares
  case-insensitively, returns the first catalog match, and does not filter by
  interaction status.
- Documented the clone-safe fetch-resolve-submit pattern: cloned Workstreams
  preserve configured source codes while receiving new interaction IDs.
- Kept the transaction wire contract unchanged. SDK requests continue to send
  only the resolved `interactionId`; they do not add `sourceCode` or
  `interactionSourceCode`.
- Preserved the pre-v1.5.0 Java interaction constructor through an overload.
  Go callers using unkeyed `WorkstreamInteraction` literals and Rust callers
  using direct struct literals must add the new field; normal catalog
  deserialization remains additive.
```

- [ ] **Step 5: Run documentation consistency scans**

Run:

```bash
rg -n "1\.4\.2" README.md go/README.md node/README.md python/README.md \
  python/operon_sdk/README.md java/README.md dotnet/README.md \
  rust/README.md rust/operon-sdk/README.md
rg -n "interactionSourceCode" README.md go/README.md node/README.md \
  python/README.md python/operon_sdk/README.md java/README.md \
  dotnet/README.md rust/README.md rust/operon-sdk/README.md CHANGELOG.md
rg -n "FindInteractionBySourceCode|findWorkstreamInteractionBySourceCode|find_interaction_by_source_code|findInteractionBySourceCode" \
  README.md go/README.md node/README.md python/README.md \
  python/operon_sdk/README.md java/README.md dotnet/README.md \
  rust/README.md rust/operon-sdk/README.md
git diff --check
```

Expected: the first scan returns no matches; the second finds only explanatory
statements that the field is absent from transaction JSON; the third covers the
root README and every relevant language README; whitespace validation passes.

- [ ] **Step 6: Commit documentation and release notes**

```bash
git add README.md go/README.md node/README.md python/README.md \
  python/operon_sdk/README.md java/README.md dotnet/README.md \
  rust/README.md rust/operon-sdk/README.md CHANGELOG.md
git commit -m "docs: document interaction source code sdk support"
```

### Task 9: Run the coordinated pre-release verification gate

**Files:**

- No intended source changes. Generated package artifacts remain untracked and
  must not be committed.

- [ ] **Step 1: Review scope and repository state before running suites**

Run:

```bash
git status --short
git log --oneline origin/main..HEAD
git diff --stat origin/main...HEAD
git diff --check origin/main...HEAD
git diff --name-only origin/main...HEAD
```

Expected: only this approved spec/plan and the six-language SDK, test, package,
README, and changelog paths are present. There are no unrelated files or
whitespace errors.

- [ ] **Step 2: Verify Go from a clean dependency state**

Run:

```bash
cd go
go mod tidy
git diff --exit-code -- go.mod go.sum
test -z "$(gofmt -l .)"
go test ./... -count=1
go vet ./...
```

Expected: tidy is a no-op; formatting, tests, and vet pass.

- [ ] **Step 3: Verify Node.js and inspect the publish payload**

Run:

```bash
cd node
npm ci
npm test
npm run lint
npm run build
npm pack --dry-run
```

Expected: the suite, lint, and build pass; the dry-run package contains the
compiled interaction model/helper declarations and expected README/package
files, without repository-only files.

- [ ] **Step 4: Verify Python and build the wheel/source distribution**

Run:

```bash
cd python/operon_sdk
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]' build twine
python -m pytest
python -m black --check .
python -m isort --check-only .
python -m mypy .
python -m build
python -m twine check dist/*
```

Expected: tests and quality checks pass, both wheel and sdist build, and Twine
accepts their metadata.

- [ ] **Step 5: Verify Java including release-profile artifacts**

Run:

```bash
cd java
mvn clean test
mvn package -DskipTests
mvn clean verify -Prelease -Dgpg.skip=true
```

Expected: tests pass; the normal JAR plus source and Javadoc release artifacts
build. Skipping GPG here makes this a non-publishing verification; signing is
required during the actual release.

- [ ] **Step 6: Verify .NET and build the release NuGet package**

Run:

```bash
cd dotnet
dotnet restore Operon.Sdk.Tests/Operon.Sdk.Tests.csproj
dotnet test Operon.Sdk.Tests/Operon.Sdk.Tests.csproj \
  --configuration Release --no-restore
dotnet pack Operon.Sdk/Operon.Sdk.csproj \
  --configuration Release --no-restore
```

Expected: tests pass and
`Operon.Sdk/bin/Release/Operon.Sdk.1.5.0.nupkg` is produced.

- [ ] **Step 7: Verify Rust and assemble the crate**

Run:

```bash
cd rust/operon-sdk
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo package --locked
```

Expected: formatting, tests, Clippy, and crate assembly pass.

- [ ] **Step 8: Run final contract and compatibility review**

Review the complete diff and explicitly confirm:

- each public interaction model, normal client decoder, and PAT decoder exposes
  the exact `sourceCode` contract;
- helper names/signatures match the approved matrix;
- all helpers trim both values, compare case-insensitively, ignore status,
  return the first match, and do no I/O or mutation;
- Java retains the old 19-argument constructor;
- Go and Rust construction considerations appear in the changelog;
- transaction request types have no `sourceCode` or `interactionSourceCode`;
- transaction regression tests assert both fields are absent and still send
  `interactionId`; and
- Python/Rust duplicate package READMEs match their repository copies.

Run these evidence scans:

```bash
git diff origin/main...HEAD -- \
  go/client_channel.go node/src/types.ts python/operon_sdk/models/__init__.py \
  java/src/main/java/cloud/operon/sdk/TransactionRequest.java \
  dotnet/Operon.Sdk/Models/TransactionRequest.cs \
  rust/operon-sdk/src/models/mod.rs
rg -n "interactionSourceCode" go/*.go node/src node/test \
  python/operon_sdk/models python/operon_sdk/tests \
  java/src/main java/src/test dotnet/Operon.Sdk dotnet/Operon.Sdk.Tests \
  rust/operon-sdk/src rust/operon-sdk/tests
diff -u python/README.md python/operon_sdk/README.md
diff -u rust/README.md rust/operon-sdk/README.md
```

Expected: model additions are confined to interaction catalog models/helpers;
`interactionSourceCode` appears only in negative tests and explanatory docs;
duplicated package READMEs are byte-identical.

- [ ] **Step 9: Confirm the release candidate is committed and clean**

Run:

```bash
git status --short
git log --oneline origin/main..HEAD
git show --stat --oneline HEAD
```

Expected: the working tree is clean and all implementation, versions, tests,
and docs are committed. Stop here and request explicit approval to publish
`1.5.0`. Passing verification does not authorize pushes, registry publication,
or tag creation.

### Task 10: Publish the coordinated 1.5.0 release after explicit approval

**Files:**

- No source edits are expected. This task changes remote Git and package
  registry state and therefore requires a separate, explicit user approval
  after Task 9 evidence is reported.

- [ ] **Step 1: Reconfirm exact commit, empty working tree, unused tags, and unused versions**

After approval, run:

```bash
git fetch --prune --tags origin
git status --short
release_commit="$(git rev-parse HEAD)"
test "$(git branch --show-current)" = "main"
test "$(git merge-base HEAD origin/main)" = "$(git rev-parse origin/main)"
test -z "$(git tag -l 'v1.5.0' 'go/v1.5.0' 'node/v1.5.0' \
  'python/v1.5.0' 'java/v1.5.0' 'dotnet/v1.5.0' 'rust/v1.5.0')"
test -z "$(git ls-remote --tags origin \
  'refs/tags/v1.5.0' 'refs/tags/go/v1.5.0' 'refs/tags/node/v1.5.0' \
  'refs/tags/python/v1.5.0' 'refs/tags/java/v1.5.0' \
  'refs/tags/dotnet/v1.5.0' 'refs/tags/rust/v1.5.0')"

npm ping
! npm view @operoncloud/operon-sdk@1.5.0 version >/dev/null 2>&1
pypi_status="$(curl -sS -o /dev/null -w '%{http_code}' \
  https://pypi.org/pypi/operon-sdk/1.5.0/json)"
test "$pypi_status" = "404"
maven_status="$(curl -sS -o /dev/null -w '%{http_code}' \
  https://repo1.maven.org/maven2/cloud/operon/operon-sdk/1.5.0/operon-sdk-1.5.0.pom)"
test "$maven_status" = "404"
nuget_versions="$(curl -fsS https://api.nuget.org/v3-flatcontainer/operon.sdk/index.json)"
! printf '%s' "$nuget_versions" | rg -q '"1.5.0"'
crates_status="$(curl -sS -o /dev/null -w '%{http_code}' \
  https://crates.io/api/v1/crates/operon-sdk/1.5.0)"
test "$crates_status" = "404"
```

Expected: the working tree is empty, `release_commit` is the reviewed
candidate, no local/remote release tag exists, and no registry already contains
`1.5.0`. Treat network failures separately from an absent version; do not
publish when registry state cannot be established.

- [ ] **Step 2: Verify publisher authentication without printing secrets**

Run:

```bash
cd node
npm whoami

cd ../python/operon_sdk
test -n "$TWINE_USERNAME"
test -n "$TWINE_PASSWORD"

test -f /Users/pavelgrebenshikov/.m2/settings.xml
rg -q '<id>central</id>' /Users/pavelgrebenshikov/.m2/settings.xml
gpg --list-secret-keys

test -n "$NUGET_API_KEY"
test -n "$CARGO_REGISTRY_TOKEN"
```

Expected: every publisher identity/credential prerequisite is present. These
commands must not echo token or password values.

- [ ] **Step 3: Rebuild and inspect final artifacts from the reviewed commit**

Run:

```bash
cd node
npm pack --dry-run

cd ../python/operon_sdk
source .venv/bin/activate
python -m twine check dist/*

cd ../../java
test -f target/operon-sdk-1.5.0.jar
test -f target/operon-sdk-1.5.0-sources.jar
test -f target/operon-sdk-1.5.0-javadoc.jar

cd ../dotnet
test -f Operon.Sdk/bin/Release/Operon.Sdk.1.5.0.nupkg

cd ../rust/operon-sdk
cargo package --locked
```

Expected: the artifacts still carry `1.5.0` and pass their package-level
checks.

- [ ] **Step 4: Push the reviewed release commit**

Run:

```bash
release_commit="$(git rev-parse HEAD)"
git push origin main
git fetch origin main
test "$(git rev-parse origin/main)" = "$release_commit"
```

Expected: `origin/main` points exactly to the reviewed release commit. If the
push is rejected, stop and reconcile/reverify; do not force-push.

- [ ] **Step 5: Publish the five registry-backed SDKs**

Publish one registry at a time, recording the resulting URL/version before
continuing:

```bash
cd java
mvn deploy -Prelease

cd ../python/operon_sdk
source .venv/bin/activate
python -m twine upload dist/operon_sdk-1.5.0*

cd ../../node
npm publish --access public

cd ../dotnet
dotnet nuget push Operon.Sdk/bin/Release/Operon.Sdk.1.5.0.nupkg \
  --api-key "$NUGET_API_KEY" \
  --source https://api.nuget.org/v3/index.json

cd ../rust/operon-sdk
cargo publish --locked
```

Expected: Maven Central, PyPI, npm, NuGet, and crates.io each accept `1.5.0`.
If any publication fails, stop, record which registries are already immutable,
fix only the blocking release issue, rerun the affected package verification,
and resume without republishing successful versions.

- [ ] **Step 6: Create and atomically push coordinated release tags**

Only after all five registry publications succeed:

```bash
release_commit="$(git rev-parse HEAD)"
git tag -a v1.5.0 "$release_commit" -m "Operon SDK v1.5.0"
git tag -a go/v1.5.0 "$release_commit" -m "Go SDK v1.5.0"
git tag -a node/v1.5.0 "$release_commit" -m "Node.js SDK v1.5.0"
git tag -a python/v1.5.0 "$release_commit" -m "Python SDK v1.5.0"
git tag -a java/v1.5.0 "$release_commit" -m "Java SDK v1.5.0"
git tag -a dotnet/v1.5.0 "$release_commit" -m ".NET SDK v1.5.0"
git tag -a rust/v1.5.0 "$release_commit" -m "Rust SDK v1.5.0"

git push --atomic origin v1.5.0 go/v1.5.0 node/v1.5.0 \
  python/v1.5.0 java/v1.5.0 dotnet/v1.5.0 rust/v1.5.0
```

Expected: all seven tags point to `release_commit` and arrive together. The Go
module becomes publishable through `go/v1.5.0`.

- [ ] **Step 7: Verify public registry and Go-module availability**

Poll each public endpoint with bounded retries until it reports the exact
version or the registry's documented propagation window expires:

```bash
npm view @operoncloud/operon-sdk@1.5.0 version
curl -fsS https://pypi.org/pypi/operon-sdk/1.5.0/json | \
  rg -q '"version":"1.5.0"'
curl -fsS https://repo1.maven.org/maven2/cloud/operon/operon-sdk/1.5.0/operon-sdk-1.5.0.pom | \
  rg -q '<version>1.5.0</version>'
curl -fsS https://api.nuget.org/v3-flatcontainer/operon.sdk/index.json | \
  rg -q '"1.5.0"'
curl -fsS https://crates.io/api/v1/crates/operon-sdk/1.5.0 | \
  rg -q '"num":"1.5.0"'
GOPROXY=https://proxy.golang.org go list -m \
  github.com/operon-cloud/operon-sdk/go@v1.5.0
```

Expected: all six public package surfaces report `1.5.0`.

- [ ] **Step 8: Verify remote tags and report release evidence**

Run:

```bash
release_commit="$(git rev-parse HEAD)"
for release_tag in v1.5.0 go/v1.5.0 node/v1.5.0 python/v1.5.0 \
  java/v1.5.0 dotnet/v1.5.0 rust/v1.5.0; do
  test "$(git rev-list -n 1 "$release_tag")" = "$release_commit"
done
git ls-remote --tags origin \
  'refs/tags/v1.5.0^{}' 'refs/tags/go/v1.5.0^{}' \
  'refs/tags/node/v1.5.0^{}' 'refs/tags/python/v1.5.0^{}' \
  'refs/tags/java/v1.5.0^{}' 'refs/tags/dotnet/v1.5.0^{}' \
  'refs/tags/rust/v1.5.0^{}'
git status --short
```

Expected: every peeled annotated tag resolves to `release_commit` and the
working tree remains clean. Report the commit, all tag names, each registry
URL/version, test/build evidence, and any propagation caveat.
