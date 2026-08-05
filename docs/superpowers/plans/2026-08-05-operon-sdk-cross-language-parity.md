# Operon SDK Cross-Language Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Release all six Operon SDKs at `1.4.2` with the approved Go-master authentication, transaction, Workstream state-catalog, active-time, movement, and runtime-correction behavior.

**Architecture:** Keep one normative behavioral contract while implementing public APIs idiomatically in each language. Each language slice owns its provider adapter, normalized token model, operation-token flow, native tests, and state helpers; root documentation and release metadata are integrated only after all slices pass independently.

**Tech Stack:** Go 1.25, Node.js 20/TypeScript/Vitest, Python 3.10+/Pydantic/httpx/pytest, Java 17/JDK HttpClient/JUnit/Maven, .NET 8/xUnit, Rust 1.75+/Tokio/reqwest/serde, Git language-prefixed module tags.

---

## File Structure and Ownership

The implementation keeps changes inside existing language boundaries:

- `go/auth.go`, `go/config.go`, `go/client*.go`, and existing Go tests own the corrected master behavior.
- `node/src/auth/provider.ts` is the new Node provider adapter and normalizer; `node/src/workstreams.ts` owns shared Workstream decoding/helpers used by client and PAT paths.
- `python/operon_sdk/auth/token_provider.py` owns the public provider protocol and normalization; `python/operon_sdk/transactions.py` owns shared omission-aware transaction serialization.
- `java/.../auth/TokenNormalizer.java` owns provider-token normalization; existing `HttpUtil` becomes the single Java request-timeout boundary.
- `dotnet/Operon.Sdk/Auth/TokenNormalizer.cs` owns provider-token normalization; optional provider capabilities are separate interfaces.
- `rust/.../auth/token_provider.rs` owns the async provider trait and normalization; Rust configuration parses URLs only during `build()` and returns typed errors.
- Root and language READMEs, package manifests, and `CHANGELOG.md` move together in the final release-metadata task.

Do not add a code generator, common runtime package, transaction `sourceCode`, raw `payloadData`, or transaction source-resource fields.

## External Release Readiness Gate

The 2026-08-05 registry audit found the Go module publicly resolvable through the Go proxy, while the configured npm, PyPI, Maven Central, and NuGet package identities returned not found. Treat `1.4.2` as the first public non-Go registry release. The crates.io identity must also be confirmed from an authenticated release environment because its anonymous API rejected the audit request.

Complete this gate before Task 12, and preferably before language implementation begins:

- confirm the releasing npm account can publish under the `@operoncloud` organization with `npm whoami` and `npm org ls operoncloud`;
- create or verify a PyPI project-owner account and load an API token as `TWINE_PASSWORD` with `TWINE_USERNAME=__token__`;
- verify the `cloud.operon` namespace in the Sonatype Central Portal, generate a Central user token for Maven server ID `central`, and make a non-expired GPG signing key available to Maven;
- create a NuGet API key authorized to push new packages and reserve `Operon.Sdk` through the first successful publication;
- authenticate Cargo for crates.io and confirm the release account is authorized to create `operon-sdk`;
- confirm repository push access for `main` and all coordinated tags.

Do not print, commit, or place registry tokens or GPG passphrases in repository files. Missing access blocks publication and tagging, but does not change the SDK implementation contract.

### Task 1: Correct the Go behavioral master

**Files:**
- Modify: `go/config.go:52-101`
- Modify: `go/auth.go:12-105`
- Modify: `go/client.go:139-201`
- Modify: `go/client_transactions.go:15-145`
- Modify: `go/client_sign.go:1-90`
- Modify: `go/client_pat.go:108-210`
- Test: `go/config_test.go`
- Test: `go/client_test.go`
- Test: `go/client_pat_test.go`

- [ ] **Step 1: Add failing mixed-auth configuration tests**

Extend `go/config_test.go` with a table proving every client-credential-only field is rejected with an injected provider:

```go
func TestConfigValidateRejectsAllMixedInjectedAuthSettings(t *testing.T) {
	tests := map[string]func(*Config){
		"client id":     func(c *Config) { c.ClientID = "client" },
		"client secret": func(c *Config) { c.ClientSecret = "secret" },
		"token url":     func(c *Config) { c.TokenURL = "https://auth.example/token" },
		"scope":         func(c *Config) { c.Scope = "transactions:write" },
		"audience":      func(c *Config) { c.Audience = []string{"client-api"} },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := Config{TokenProvider: staticTokenProvider{}}
			mutate(&cfg)
			require.ErrorContains(t, cfg.Validate(), "TokenProvider cannot be used")
		})
	}
}
```

- [ ] **Step 2: Run the Go configuration test and verify it fails**

Run: `cd go && go test ./... -run TestConfigValidateRejectsAllMixedInjectedAuthSettings -count=1`

Expected: FAIL because provider mode currently permits token URL, scope, and audience.

- [ ] **Step 3: Enforce auth-mode selection before defaults**

Update `Config.Validate` so provider mode rejects all five mixed fields and never fills `DefaultTokenURL`:

```go
if c.TokenProvider != nil {
	if strings.TrimSpace(c.ClientID) != "" ||
		strings.TrimSpace(c.ClientSecret) != "" ||
		strings.TrimSpace(c.TokenURL) != "" ||
		strings.TrimSpace(c.Scope) != "" ||
		len(c.Audience) != 0 {
		return errors.New("TokenProvider cannot be used with client credential settings")
	}
	c.TokenURL = ""
} else {
	tokenURL := strings.TrimSpace(c.TokenURL)
	if tokenURL == "" {
		tokenURL = DefaultTokenURL
	}
	if _, err := url.ParseRequestURI(tokenURL); err != nil {
		return fmt.Errorf("invalid TokenURL: %w", err)
	}
	c.TokenURL = strings.TrimRight(tokenURL, "/")

	if strings.TrimSpace(c.ClientID) == "" {
		return errors.New("ClientID is required")
	}
	if strings.TrimSpace(c.ClientSecret) == "" {
		return errors.New("ClientSecret is required")
	}
}
```

- [ ] **Step 4: Add failing current-operation DID and PAT active-time tests**

Add `TestClientSubmitTransactionRejectsMissingDIDOnCurrentOperationToken` to `go/client_test.go`. Its rotating provider returns a token with a DID during initialization and a token without a DID for the transaction operation. Assert the error contains `participant DID unavailable on access token` and the fake server receives zero `/v1/dids/self/sign` calls.

Extend `TestClientSubmitTransactionUsesSameInjectedTokenForSignAndSubmit` to capture both Authorization headers and compare them. Extend `TestSubmitTransactionWithPATSuccess` to set an integer pointer with value zero and assert the JSON body contains `"activeTimeSeconds": 0`.

Keep the Go master tests explicit for manual-signature bypass, deterministic raw-payload hashing, negative active-time rejection, state-field pass-through without transaction `sourceCode`, hash-only PAT submission, and structured API errors. Add a focused assertion in the nearest existing test if any of those checks is currently implicit.

- [ ] **Step 5: Run the focused Go transaction tests and verify they fail**

Run:

```bash
cd go
go test ./... -run 'TestClientSubmitTransactionRejectsMissingDIDOnCurrentOperationToken|TestSubmitTransactionWithPATSuccess|TestClientSubmitTransactionUsesSameInjectedTokenForSignAndSubmit' -count=1
```

Expected: FAIL because the DID cache is sticky and PAT submission drops active time.

- [ ] **Step 6: Return the normalized token from the client token helper**

Replace the string-only helper with an internal token-returning helper and make cached metadata replacement-based:

```go
func (c *Client) token(ctx context.Context) (auth.Token, error) {
	token, err := c.tokens.Token(ctx)
	if err != nil {
		return auth.Token{}, err
	}

	c.participantMu.Lock()
	c.participantDID = strings.TrimSpace(token.ParticipantDID)
	c.participantID = strings.TrimSpace(token.ParticipantID)
	c.participantName = strings.TrimSpace(token.ParticipantName)
	c.workstreamID = strings.TrimSpace(token.WorkstreamID)
	c.customerID = strings.TrimSpace(token.CustomerID)
	c.workspaceID = strings.TrimSpace(token.WorkspaceID)
	c.email = strings.TrimSpace(token.Email)
	c.name = strings.TrimSpace(token.Name)
	c.tenantIDs = append([]string(nil), token.TenantIDs...)
	c.roles = append([]string(nil), token.Roles...)
	c.memberID = strings.TrimSpace(token.MemberID)
	c.sessionID = strings.TrimSpace(token.SessionID)
	c.orgID = strings.TrimSpace(token.OrgID)
	c.participantMu.Unlock()
	return token, nil
}

func (c *Client) tokenValue(ctx context.Context) (string, error) {
	token, err := c.token(ctx)
	return token.AccessToken, err
}
```

In `SubmitTransaction`, select `operationToken := c.token(ctx)` after enrichment, reject a blank `operationToken.ParticipantDID` before `signer.Sign`, and pass `operationToken.AccessToken` to both signing and submission. Apply the same pre-sign DID ordering to `GenerateSignatureHeaders`.

- [ ] **Step 7: Forward PAT active time**

Add the missing assignment in `SubmitTransactionWithPAT`:

```go
ActiveTimeSeconds: req.ActiveTimeSeconds,
```

- [ ] **Step 8: Run the complete Go quality gate**

Run:

```bash
cd go
gofmt -w auth.go config.go client.go client_transactions.go client_sign.go client_pat.go \
  config_test.go client_test.go client_pat_test.go
go test ./... -count=1
go vet ./...
test -z "$(gofmt -l .)"
```

Expected: all tests and vet pass; `gofmt -l` prints nothing.

- [ ] **Step 9: Commit the Go correction**

```bash
git add go/auth.go go/config.go go/client.go go/client_transactions.go go/client_sign.go \
  go/client_pat.go go/config_test.go go/client_test.go go/client_pat_test.go
git commit -m "fix(go): align auth and PAT transaction behavior"
```

### Task 2: Add Node.js injectable authentication and operation-token parity

**Files:**
- Create: `node/src/auth/provider.ts`
- Modify: `node/src/auth/token-manager.ts`
- Modify: `node/src/auth/claims.ts`
- Modify: `node/src/config.ts`
- Modify: `node/src/types.ts`
- Modify: `node/src/client.ts`
- Modify: `node/src/index.ts`
- Test: `node/test/config.test.ts`
- Create: `node/test/provider.test.ts`
- Test: `node/test/client.test.ts`

- [ ] **Step 1: Add failing Node provider/config tests**

Add tests for provider-only config, complete client credentials, no auth, each mixed field, blank provider token, JWT fallback, explicit scalar precedence, absent-scalar fallback, explicit empty and absent collection behavior, opaque bearers, and explicit-versus-`exp` expiration. The fixture requires only `token()`:

```ts
const provider: TokenProvider = {
  token: vi.fn().mockResolvedValue({ accessToken: jwt })
};

const config = createConfig({ tokenProvider: provider, fetchImpl });
expect(config.tokenProvider).toBe(provider);
expect(config.tokenUrl).toBeUndefined();
```

For collection precedence, assert `{ roles: [], tenantIds: [] }` stays empty even when the JWT contains values.

- [ ] **Step 2: Run the focused Node tests and verify they fail**

Run: `cd node && npm test -- --run test/config.test.ts test/provider.test.ts`

Expected: FAIL because `tokenProvider` is not public and credentials are required.

- [ ] **Step 3: Define the public provider and normalization adapter**

Create `node/src/auth/provider.ts`:

```ts
import { decodeTokenClaims } from './claims.js';
import type { AccessToken } from '../types.js';

export interface TokenProvider {
  token(signal?: AbortSignal): Promise<AccessToken>;
  forceRefresh?(signal?: AbortSignal): Promise<AccessToken>;
}

export function normalizeProviderToken(input: AccessToken): AccessToken {
  const accessToken = input.accessToken?.trim();
  if (!accessToken) throw new Error('token provider returned empty access token');

  const claims = decodeTokenClaims(accessToken);
  const scalar = (value: string | undefined, fallback: string | undefined) =>
    value?.trim() || fallback?.trim() || undefined;
  const list = (value: string[] | undefined, fallback: string[] | undefined) =>
    (value === undefined ? fallback : value)?.map((entry) => entry.trim()).filter(Boolean);
  const workstreamId = scalar(
    input.workstreamId,
    scalar(input.channelId, claims.workstreamId)
  );
  const expiresAtUnix = input.expiresAtUnix ?? claims.expiresAtUnix;

  return {
    accessToken,
    expiresAt: input.expiresAt ??
      (claims.expiresAtUnix === undefined ? undefined : new Date(claims.expiresAtUnix * 1000)),
    participantDid: scalar(input.participantDid, claims.participantDid),
    participantId: scalar(input.participantId, claims.participantId),
    participantName: scalar(input.participantName, claims.participantName),
    workstreamId,
    channelId: workstreamId,
    workspaceId: scalar(input.workspaceId, claims.workspaceId),
    customerId: scalar(input.customerId, claims.customerId),
    email: scalar(input.email, claims.email),
    name: scalar(input.name, claims.name),
    tenantIds: list(input.tenantIds, claims.tenantIds),
    roles: list(input.roles, claims.roles),
    memberId: scalar(input.memberId, claims.memberId),
    sessionId: scalar(input.sessionId, claims.sessionId),
    orgId: scalar(input.orgId, claims.orgId),
    clientId: scalar(input.clientId, claims.clientId),
    authorizedParty: scalar(input.authorizedParty, claims.authorizedParty),
    expiresAtUnix
  };
}

export class InjectedTokenManager {
  constructor(private readonly provider: TokenProvider) {}

  async token(signal?: AbortSignal) {
    return normalizeProviderToken(await this.provider.token(signal));
  }

  async forceRefresh(signal?: AbortSignal) {
    const result = this.provider.forceRefresh
      ? await this.provider.forceRefresh(signal)
      : await this.provider.token(signal);
    return normalizeProviderToken(result);
  }

  clear(): void {}
}
```

Extend `TokenClaims` and `AccessToken` with `participantName`; make `AccessToken.expiresAt`, `tenantIds`, and `roles` optional so absence remains distinguishable from explicit emptiness. Decode `participant_name` in `claims.ts`. Since only the client-credential manager reuses tokens by expiration, change its cache guard to `return token.expiresAt !== undefined && token.expiresAt.getTime() - Date.now() > this.config.tokenLeewayMs`. An injected provider owns its cache, so `InjectedTokenManager.clear()` is intentionally a no-op and the public provider surface stays limited to normal acquisition plus optional force refresh.

- [ ] **Step 4: Make Node configuration mode-aware**

Make `clientId` and `clientSecret` optional in `OperonConfigInput` and add `tokenProvider?: TokenProvider`. Model normalized auth as a discriminated union so the client-credential manager never receives optional credential fields:

```ts
export type OperonConfig = CommonOperonConfig &
  (| {
        tokenProvider: TokenProvider;
        clientId?: never;
        clientSecret?: never;
        tokenUrl?: never;
        scope?: never;
        audience?: never;
      }
    | {
        tokenProvider?: never;
        clientId: string;
        clientSecret: string;
        tokenUrl: string;
        scope?: string;
        audience: string[];
      });
```

Move the non-auth fields currently on `OperonConfig` into `CommonOperonConfig`. In `createConfig`, select provider mode before defaults and reject nonblank client ID, client secret, token URL, scope, or nonempty audience when a provider is supplied. In credential mode, require credentials and apply `DEFAULT_TOKEN_URL`. Change `ClientCredentialsManager` to accept `CommonOperonConfig & Extract<OperonConfig, { tokenProvider?: never }>` so its token URL and credential use remains type-safe.

- [ ] **Step 5: Run provider/config tests and verify they pass**

Run: `cd node && npm test -- --run test/config.test.ts test/provider.test.ts`

Expected: PASS.

- [ ] **Step 6: Add failing Node operation-token tests**

In `node/test/client.test.ts`, add:

- a rotating-provider test that allows initialization/catalog calls, records the bearer selected after enrichment, and asserts sign and submit use that same bearer;
- a stale-DID regression where initialization returns a DID but the operation token does not, asserting `ValidationError` before `/v1/dids/self/sign`;
- a heartbeat 401 test with a provider that has no `forceRefresh`, asserting `token()` is called again without an immediate second heartbeat;
- an assertion that submitted JSON contains `payloadHash`, excludes `payloadData`, omits absent optional fields, and retains `activeTimeSeconds: 0`.

Retain or add explicit assertions that a supplied manual signature bypasses self-signing, raw payloads hash deterministically, negative active time fails before transport, caller state fields pass through without `sourceCode`, PAT submission uses the same hash-only wire shape, and API errors preserve status plus server code/detail.

- [ ] **Step 7: Run the Node client tests and verify they fail**

Run: `cd node && npm test -- --run test/client.test.ts`

Expected: FAIL because the client always constructs `ClientCredentialsManager`, caches sticky identity fields, and signs before validating the current token DID.

- [ ] **Step 8: Wire provider mode and current-token identity into `OperonClient`**

Select the manager in the constructor:

```ts
this.tokens = this.config.tokenProvider
  ? new InjectedTokenManager(this.config.tokenProvider)
  : new ClientCredentialsManager(this.config);
```

Replace token context on each call rather than retaining prior values. Pass the full `AccessToken` into `resolveSignature` and guard before signing:

```ts
if (!token.participantDid?.trim()) {
  throw new ValidationError('participant DID unavailable on access token');
}
const signingResult = await this.signer.sign(
  token.accessToken,
  request.payloadHash!,
  algorithm,
  signal
);
```

Keep that same `token.accessToken` for transaction creation. Route heartbeat refresh through `InjectedTokenManager.forceRefresh`, which supplies the normal-token fallback.

- [ ] **Step 9: Export the provider and run Node quality checks**

Export `TokenProvider` from `node/src/index.ts`, then run:

```bash
cd node
npm test
npm run lint
npm run build
```

Expected: all commands pass.

- [ ] **Step 10: Commit Node authentication parity**

```bash
git add node/src/auth/provider.ts node/src/auth/token-manager.ts node/src/auth/claims.ts \
  node/src/config.ts node/src/types.ts node/src/client.ts node/src/index.ts \
  node/test/config.test.ts node/test/provider.test.ts node/test/client.test.ts
git commit -m "feat(node): add injectable auth parity"
```

### Task 3: Add Node.js Workstream state-catalog parity

**Files:**
- Create: `node/src/workstreams.ts`
- Modify: `node/src/types.ts`
- Modify: `node/src/client.ts`
- Modify: `node/src/pat.ts`
- Modify: `node/src/index.ts`
- Test: `node/test/client.test.ts`
- Test: `node/test/pat-session.test.ts`

- [ ] **Step 1: Add failing state decode/helper tests**

Use a Workstream response containing two states, duplicate case-insensitive source codes, SLA flags, and `defaultStateId`. Assert client and PAT retrieval retain every field:

```ts
expect(findWorkstreamState(workstream, ' STATE-1 ')?.id).toBe('state-1');
expect(findWorkstreamStateByName(workstream, ' review ')?.name).toBe('Review');
expect(findWorkstreamStateBySourceCode(workstream, ' clinical ')?.id).toBe('state-1');
expect(defaultWorkstreamState(workstream)?.id).toBe('state-1');
expect(activeWorkstreamStates(workstream).map((state) => state.id)).toEqual(['state-1']);
```

Mutate the returned active array and first object, then assert the original Workstream states are unchanged.

- [ ] **Step 2: Run the state tests and verify they fail**

Run: `cd node && npm test -- --run test/client.test.ts test/pat-session.test.ts`

Expected: FAIL because nested state fields and helpers are missing.

- [ ] **Step 3: Implement the shared decoder and pure helpers**

Extend `WorkstreamState` with `sourceCode?: string`, `slaClockStart: boolean`, and `slaClockStop: boolean`. Create `node/src/workstreams.ts` with one decoder used by both client and PAT paths:

```ts
const normalized = (value: string | undefined) => value?.trim().toLocaleLowerCase() ?? '';

export function findWorkstreamState(
  workstream: Workstream | undefined,
  id: string
): WorkstreamState | undefined {
  const needle = normalized(id);
  return needle ? workstream?.states?.find((state) => normalized(state.id) === needle) : undefined;
}

export function findWorkstreamStateByName(workstream: Workstream | undefined, name: string) {
  const needle = normalized(name);
  return needle ? workstream?.states?.find((state) => normalized(state.name) === needle) : undefined;
}

export function findWorkstreamStateBySourceCode(
  workstream: Workstream | undefined,
  sourceCode: string
) {
  const needle = normalized(sourceCode);
  return needle
    ? workstream?.states?.find((state) => normalized(state.sourceCode) === needle)
    : undefined;
}

export const defaultWorkstreamState = (workstream: Workstream | undefined) =>
  findWorkstreamState(workstream, workstream?.defaultStateId ?? '');

export const activeWorkstreamStates = (workstream: Workstream | undefined) =>
  (workstream?.states ?? [])
    .filter((state) => normalized(state.status) === 'active')
    .map((state) => ({ ...state }));
```

The decoder sets both SLA booleans with `Boolean(value.slaClockStart)` and preserves API order.

- [ ] **Step 4: Replace duplicate client/PAT Workstream decoding**

Import the shared decoder into `client.ts` and `pat.ts`; remove their private state mappings. Export the helpers from `index.ts`.

- [ ] **Step 5: Run Node tests, lint, and build**

Run the three commands from Task 2 Step 9.

Expected: PASS.

- [ ] **Step 6: Commit Node state parity**

```bash
git add node/src/workstreams.ts node/src/types.ts node/src/client.ts node/src/pat.ts \
  node/src/index.ts node/test/client.test.ts node/test/pat-session.test.ts
git commit -m "feat(node): add workstream state catalog parity"
```

### Task 4: Add Python injectable authentication and transaction parity

**Files:**
- Modify: `python/operon_sdk/config.py`
- Modify: `python/operon_sdk/auth/token_provider.py`
- Modify: `python/operon_sdk/auth/__init__.py`
- Create: `python/operon_sdk/transactions.py`
- Modify: `python/operon_sdk/client.py`
- Modify: `python/operon_sdk/pat.py`
- Modify: `python/operon_sdk/__init__.py`
- Test: `python/operon_sdk/tests/test_config.py`
- Test: `python/operon_sdk/tests/test_token_provider.py`
- Test: `python/operon_sdk/tests/test_client.py`
- Test: `python/operon_sdk/tests/test_pat_session.py`

- [ ] **Step 1: Add failing Python config/provider normalization tests**

Define a provider with only `get_token`, configure it through `OperonConfig(token_provider=provider)`, and test provider-only, complete-credentials, no-auth, and every mixed-auth case. Add normalization assertions for JWT fallback, `participant_name`, explicit-versus-fallback expiration, explicit scalar precedence, absent scalar fallback, explicit empty and absent lists, opaque bearers, and blank bearer rejection:

```python
class StaticProvider:
    def __init__(self, token: AccessToken) -> None:
        self.token = token

    async def get_token(self) -> AccessToken:
        return self.token
```

- [ ] **Step 2: Run focused Python auth tests and verify they fail**

Run:

```bash
cd python/operon_sdk
test -x .venv/bin/python || python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest tests/test_config.py tests/test_token_provider.py -q
```

Expected: FAIL because credentials and expiration are mandatory and no public provider protocol/normalizer exists.

- [ ] **Step 3: Define the Python provider protocol and normalized token**

In `auth/token_provider.py`, make provider-supplied fields optional where absence matters and add:

```python
class TokenProvider(Protocol):
    async def get_token(self) -> AccessToken: ...


def normalize_access_token(token: AccessToken) -> AccessToken:
    value = token.value.strip()
    if not value:
        raise ValidationError("token provider returned empty access token")
    claims = decode_token_claims(value)

    def scalar(primary: str, fallback: str) -> str:
        return primary.strip() or fallback.strip()

    def values(primary: Optional[List[str]], fallback: List[str]) -> Optional[List[str]]:
        selected = fallback if primary is None else primary
        return [item.strip() for item in selected if item.strip()]

    expires_at = token.expires_at
    if expires_at is None and claims.expires_at_unix:
        expires_at = datetime.fromtimestamp(claims.expires_at_unix, tz=timezone.utc)

    return AccessToken(
        value=value,
        expires_at=expires_at,
        participant_did=scalar(token.participant_did, claims.participant_did),
        participant_id=scalar(token.participant_id, claims.participant_id),
        participant_name=scalar(token.participant_name, claims.participant_name),
        workstream_id=scalar(token.workstream_id, claims.workstream_id),
        workspace_id=scalar(token.workspace_id, claims.workspace_id),
        customer_id=scalar(token.customer_id, claims.customer_id),
        email=scalar(token.email, claims.email),
        name=scalar(token.name, claims.name),
        tenant_ids=values(token.tenant_ids, claims.tenant_ids),
        roles=values(token.roles, claims.roles),
        member_id=scalar(token.member_id, claims.member_id),
        session_id=scalar(token.session_id, claims.session_id),
        org_id=scalar(token.org_id, claims.org_id),
        client_id=scalar(token.client_id, claims.client_id),
        authorized_party=scalar(token.authorized_party, claims.authorized_party),
        expires_at_unix=token.expires_at_unix or claims.expires_at_unix,
    )
```

Add `participant_name` to claims/token dataclasses. Keep client-credential token expiry concrete; its provider cache continues to own refresh.

- [ ] **Step 4: Make `OperonConfig` select auth mode before token URL defaults**

Give `client_id`, `client_secret`, and `token_url` empty defaults and add `token_provider: Optional[TokenProvider]`. In `__post_init__`, reject provider plus any nonblank credentials/token URL/scope/nonempty audience; otherwise require credentials and fill `DEFAULT_TOKEN_URL`. Use `TYPE_CHECKING` for the provider annotation to avoid import cycles.

- [ ] **Step 5: Run Python auth/config tests and verify they pass**

Run: `cd python/operon_sdk && .venv/bin/python -m pytest tests/test_config.py tests/test_token_provider.py -q`

Expected: PASS.

- [ ] **Step 6: Add failing Python transaction-flow and omission tests**

Add tests proving:

- initialization/catalog requests may acquire separate tokens but no provider call occurs between sign and submit;
- captured sign and submit bearer values match;
- a current operation token without DID fails before the sign route even if initialization had a DID;
- heartbeat 401 calls `force_refresh` when present and falls back to `get_token` when absent;
- client and PAT JSON omit blank state, zero default ROI, blank attribution/context, null active time, and empty tags;
- explicit `active_time_seconds=0` is serialized;
- JSON contains only `payloadHash`, never `payloadData`.

Retain or add explicit assertions for manual-signature bypass, deterministic raw-payload hashing, negative active-time rejection before transport, state-field pass-through without `sourceCode`, and status/server-detail preservation on HTTP errors.

- [ ] **Step 7: Run focused Python client/PAT tests and verify they fail**

Run: `cd python/operon_sdk && .venv/bin/python -m pytest tests/test_client.py tests/test_pat_session.py -q`

Expected: FAIL because `_token_value` returns only a string, DID validation occurs after signing in one path, refresh is mandatory, and submission dictionaries contain language defaults.

- [ ] **Step 8: Centralize omission-aware transaction serialization**

Create `transactions.py` with one builder used by client and PAT submission:

```python
def build_transaction_submission(
    request: TransactionRequest,
    payload_hash: str,
    timestamp: datetime,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "correlationId": request.correlation_id.strip(),
        "workstreamId": request.workstream_id.strip(),
        "interactionId": request.interaction_id.strip(),
        "timestamp": timestamp.isoformat(),
        "sourceDid": request.source_did.strip(),
        "targetDid": request.target_did.strip(),
        "signature": request.signature.model_dump(by_alias=True, exclude_none=True),
        "payloadHash": payload_hash,
    }
    optional_strings = {
        "roiClassification": request.roi_classification,
        "state": request.state,
        "stateId": request.state_id,
        "stateLabel": request.state_label,
        "label": request.label,
        "actorExternalId": request.actor_external_id,
        "actorExternalDisplayName": request.actor_external_display_name,
        "actorExternalSource": request.actor_external_source,
        "assigneeExternalId": request.assignee_external_id,
        "assigneeExternalDisplayName": request.assignee_external_display_name,
        "assigneeExternalSource": request.assignee_external_source,
        "customerId": request.customer_id,
        "workspaceId": request.workspace_id,
        "createdBy": request.created_by,
    }
    body.update({key: value.strip() for key, value in optional_strings.items() if value.strip()})
    optional_numbers = {
        "roiCost": request.roi_cost,
        "roiTime": request.roi_time,
        "roiBaseCost": request.roi_base_cost,
        "roiBaseTime": request.roi_base_time,
        "roiCostSaving": request.roi_cost_saving,
        "roiTimeSaving": request.roi_time_saving,
    }
    body.update({key: value for key, value in optional_numbers.items() if value != 0})
    if request.active_time_seconds is not None:
        body["activeTimeSeconds"] = request.active_time_seconds
    tags = [tag.strip() for tag in request.tags if tag.strip()]
    if tags:
        body["tags"] = tags
    return body
```

- [ ] **Step 9: Use normalized full tokens at Python operation boundaries**

Select `config.token_provider` or `ClientCredentialsTokenProvider` in the client. Replace `_token_value()` with `_token()` returning a normalized `AccessToken`, replace all cached metadata on every token, and use the current token's DID before calling `_self_sign`. Pass `operation_token.value` to both sign and submit. Detect optional heartbeat refresh with `getattr(provider, "force_refresh", None)` and call `get_token()` when absent.

- [ ] **Step 10: Run Python quality checks**

Run:

```bash
cd python/operon_sdk
.venv/bin/python -m black .
.venv/bin/python -m isort .
.venv/bin/python -m pytest -q
.venv/bin/python -m black --check .
.venv/bin/python -m isort --check-only .
.venv/bin/python -m mypy .
```

Expected: all commands pass.

- [ ] **Step 11: Commit Python auth/transaction parity**

```bash
git add python/operon_sdk/config.py python/operon_sdk/auth/token_provider.py \
  python/operon_sdk/auth/__init__.py python/operon_sdk/transactions.py \
  python/operon_sdk/client.py python/operon_sdk/pat.py python/operon_sdk/__init__.py \
  python/operon_sdk/tests/test_config.py python/operon_sdk/tests/test_token_provider.py \
  python/operon_sdk/tests/test_client.py python/operon_sdk/tests/test_pat_session.py
git commit -m "feat(python): add injectable auth and transaction parity"
```

### Task 5: Add Python Workstream state-catalog parity

**Files:**
- Modify: `python/operon_sdk/models/__init__.py:290-320`
- Modify: `python/operon_sdk/__init__.py`
- Test: `python/operon_sdk/tests/test_client.py`
- Test: `python/operon_sdk/tests/test_pat_session.py`

- [ ] **Step 1: Add failing Python state model/helper tests**

Assert both client and PAT `Workstream` parsing preserve `sourceCode`, both SLA flags, and `defaultStateId`. Add direct model tests for trim/case-insensitive first-match lookup, missing/default behavior, active order, and defensive copies.

- [ ] **Step 2: Run focused state tests and verify they fail**

Run: `cd python/operon_sdk && .venv/bin/python -m pytest tests/test_client.py tests/test_pat_session.py -k workstream_state -q`

Expected: FAIL because the fields and methods are absent.

- [ ] **Step 3: Implement Python state fields and methods**

```python
class WorkstreamState(BaseModel):
    id: str
    name: str
    status: str = ""
    source_code: str = Field(default="", alias="sourceCode")
    sla_clock_start: bool = Field(default=False, alias="slaClockStart")
    sla_clock_stop: bool = Field(default=False, alias="slaClockStop")

    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class Workstream(BaseModel):
    id: str
    created_at: Optional[datetime] = Field(default=None, alias="createdAt")
    updated_at: Optional[datetime] = Field(default=None, alias="updatedAt")
    created_by: str = Field(default="", alias="createdBy")
    updated_by: str = Field(default="", alias="updatedBy")
    version: int = 0
    customer_id: str = Field(default="", alias="customerId")
    workspace_id: str = Field(default="", alias="workspaceId")
    name: str = ""
    description: str = ""
    mode: str = ""
    type: str = ""
    status: str = ""
    states: List[WorkstreamState] = Field(default_factory=list)
    default_state_id: str = Field(default="", alias="defaultStateId")
    interaction_ids: List[str] = Field(default_factory=list, alias="interactionIds")
    hcs_test_topic_id: str = Field(default="", alias="hcsTestTopicId")
    hcs_live_topic_id: str = Field(default="", alias="hcsLiveTopicId")

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    def _find(
        self,
        value: str,
        selector: Callable[[WorkstreamState], str],
    ) -> Optional[WorkstreamState]:
        needle = value.strip().casefold()
        if not needle:
            return None
        return next(
            (state for state in self.states if selector(state).strip().casefold() == needle),
            None,
        )

    def find_state(self, state_id: str) -> Optional[WorkstreamState]:
        return self._find(state_id, lambda state: state.id)

    def find_state_by_name(self, name: str) -> Optional[WorkstreamState]:
        return self._find(name, lambda state: state.name)

    def find_state_by_source_code(self, source_code: str) -> Optional[WorkstreamState]:
        return self._find(source_code, lambda state: state.source_code)

    def default_state(self) -> Optional[WorkstreamState]:
        return self.find_state(self.default_state_id)

    def active_states(self) -> List[WorkstreamState]:
        return [
            state.model_copy(deep=True)
            for state in self.states
            if state.status.strip().casefold() == "active"
        ]
```

Import `Callable` and export the types through the existing model/public export surfaces.

- [ ] **Step 4: Run Python quality checks**

Run the four commands from Task 4 Step 10.

Expected: PASS.

- [ ] **Step 5: Commit Python state parity**

```bash
git add python/operon_sdk/models/__init__.py python/operon_sdk/__init__.py \
  python/operon_sdk/tests/test_client.py python/operon_sdk/tests/test_pat_session.py
git commit -m "feat(python): add workstream state catalog parity"
```

### Task 6: Add Java injectable authentication and operation-token parity

**Files:**
- Create: `java/src/main/java/cloud/operon/sdk/auth/TokenNormalizer.java`
- Modify: `java/src/main/java/cloud/operon/sdk/auth/Token.java`
- Modify: `java/src/main/java/cloud/operon/sdk/auth/DecodedClaims.java`
- Modify: `java/src/main/java/cloud/operon/sdk/auth/TokenProvider.java`
- Modify: `java/src/main/java/cloud/operon/sdk/auth/ClientCredentialsManager.java`
- Modify: `java/src/main/java/cloud/operon/sdk/Config.java`
- Modify: `java/src/main/java/cloud/operon/sdk/OperonClient.java`
- Test: `java/src/test/java/cloud/operon/sdk/ConfigTest.java`
- Create: `java/src/test/java/cloud/operon/sdk/auth/TokenNormalizerTest.java`
- Test: `java/src/test/java/cloud/operon/sdk/OperonClientTest.java`

- [ ] **Step 1: Add failing Java provider/config/normalization tests**

Use `Config.builder().tokenProvider(provider).build()` with a provider that implements only `token()`. Test provider-only, complete-credentials, no-auth, every mixed setting, blank token, claim fallback, `participant_name`, explicit precedence, null-versus-empty collections, opaque token handling, and explicit-versus-`exp` expiration.

- [ ] **Step 2: Run focused Java auth tests and verify they fail**

Run: `cd java && mvn -q -Dtest=ConfigTest,TokenNormalizerTest test`

Expected: FAIL because `Config` cannot accept a provider and no normalizer exists.

- [ ] **Step 3: Add Java provider mode and normalized token metadata**

Add `TokenProvider tokenProvider` to `Config` and its builder. In `withDefaults()`, select provider mode before token URL defaults, reject provider plus credentials/token URL/scope/audience, and require credentials only in client-credentials mode. The normalized provider-mode config keeps `tokenUrl`, `clientId`, and `clientSecret` null and the builder returned by `withDefaults()` must include `.tokenProvider(tokenProvider)` so the selected provider is not lost. `OperonClient` selects:

```java
this.tokenProvider = this.config.getTokenProvider() != null
    ? this.config.getTokenProvider()
    : new ClientCredentialsManager(
        this.httpClient,
        this.config.getTokenUrl(),
        this.config.getClientId(),
        this.config.getClientSecret(),
        this.config.getScope(),
        this.config.getAudience(),
        this.config.getTokenLeeway(),
        this.config.getHttpTimeout()
    );
```

Add `participantName` to `Token` and `DecodedClaims`, and allow `Token.getExpiry()` to be null for injected opaque tokens. Keep `TokenProvider.token()` as the only abstract method; its existing default `forceRefresh()` remains the optional-refresh fallback. The client-credential manager continues to return a concrete expiry for its own cache.

Create `TokenNormalizer.normalize(Token)` with nonblank access-token validation, JWT scalar/list/expiry fallback, explicit nonblank scalar precedence, and `null` versus empty-list collection semantics. Call it from the client's `getToken()`.

- [ ] **Step 4: Run Java auth tests and verify they pass**

Run: `cd java && mvn -q -Dtest=ConfigTest,TokenNormalizerTest test`

Expected: PASS.

- [ ] **Step 5: Add failing Java operation-token tests**

Add a rotating-provider test asserting one bearer across self-sign and transaction creation after enrichment. Add a stale-DID test where initialization has a DID and the operation token does not; assert no signing request. Add heartbeat 401 coverage with the interface's default refresh fallback. Assert transaction JSON contains `payloadHash`, excludes `payloadData`, omits absent optionals, and preserves `activeTimeSeconds = 0`. Retain or add manual-signature bypass, deterministic raw-payload hashing, negative active-time rejection, caller-state pass-through without `sourceCode`, PAT hash-only parity, and structured API-error assertions.

- [ ] **Step 6: Run the Java client test and verify it fails**

Run: `cd java && mvn -q -Dtest=OperonClientTest test`

Expected: FAIL because the client cannot use the supplied provider and signs without checking the current token DID.

- [ ] **Step 7: Enforce the Java operation-token boundary**

In `submitTransaction`, complete metadata enrichment before selecting the operation token. Pass that `Token` to signing and use its bearer for transaction creation. Before `signer.sign`, require:

```java
String participantDid = trimToNull(token.getParticipantDid());
if (participantDid == null) {
    throw new OperonException("participant DID unavailable on access token");
}
```

Replace all cached metadata fields on every normalized token instead of retaining old values. Use the same pre-sign ordering in `generateSignatureHeaders`.

- [ ] **Step 8: Run the Java suite and commit**

Run: `cd java && mvn test`

Expected: BUILD SUCCESS.

```bash
git add java/src/main/java/cloud/operon/sdk/auth/TokenNormalizer.java \
  java/src/main/java/cloud/operon/sdk/auth/Token.java \
  java/src/main/java/cloud/operon/sdk/auth/DecodedClaims.java \
  java/src/main/java/cloud/operon/sdk/auth/TokenProvider.java \
  java/src/main/java/cloud/operon/sdk/auth/ClientCredentialsManager.java \
  java/src/main/java/cloud/operon/sdk/Config.java \
  java/src/main/java/cloud/operon/sdk/OperonClient.java \
  java/src/test/java/cloud/operon/sdk/ConfigTest.java \
  java/src/test/java/cloud/operon/sdk/auth/TokenNormalizerTest.java \
  java/src/test/java/cloud/operon/sdk/OperonClientTest.java
git commit -m "feat(java): add injectable auth parity"
```

### Task 7: Add Java state-catalog parity and request deadlines

**Files:**
- Modify: `java/src/main/java/cloud/operon/sdk/WorkstreamState.java`
- Modify: `java/src/main/java/cloud/operon/sdk/Workstream.java`
- Modify: `java/src/main/java/cloud/operon/sdk/internal/HttpUtil.java`
- Modify: `java/src/main/java/cloud/operon/sdk/signing/SelfSigner.java`
- Modify: `java/src/main/java/cloud/operon/sdk/OperonClient.java`
- Modify: `java/src/main/java/cloud/operon/sdk/PatHelpers.java`
- Modify: `java/src/main/java/cloud/operon/sdk/SessionValidator.java`
- Test: `java/src/test/java/cloud/operon/sdk/OperonClientTest.java`
- Test: `java/src/test/java/cloud/operon/sdk/PatHelpersTest.java`
- Create: `java/src/test/java/cloud/operon/sdk/WorkstreamTest.java`

- [ ] **Step 1: Add failing Java state tests**

Decode the same state fixture through `OperonClient.getWorkstream()` and `PatHelpers.fetchWorkstream()`. Add `WorkstreamTest` assertions for case-insensitive trimmed ID/name/source-code lookup, first API-order match, blank/missing results, default-state resolution, active order, and immutable returned active lists.

- [ ] **Step 2: Run the Java state tests and verify they fail**

Run: `cd java && mvn -q -Dtest=WorkstreamTest,OperonClientTest,PatHelpersTest test`

Expected: FAIL because the three state fields and helper methods are missing.

- [ ] **Step 3: Extend Java state records and add local helpers**

Use an immutable state record:

```java
public record WorkstreamState(
    String id,
    String name,
    String status,
    String sourceCode,
    boolean slaClockStart,
    boolean slaClockStop
) {
}
```

Add this compact constructor and these methods inside the existing `Workstream` record body without changing its component list:

```java
public Workstream {
    states = states == null ? List.of() : List.copyOf(states);
    interactionIds = interactionIds == null ? List.of() : List.copyOf(interactionIds);
}

public Optional<WorkstreamState> findState(String id) {
    return find(id, WorkstreamState::id);
}

public Optional<WorkstreamState> findStateByName(String name) {
    return find(name, WorkstreamState::name);
}

public Optional<WorkstreamState> findStateBySourceCode(String sourceCode) {
    return find(sourceCode, WorkstreamState::sourceCode);
}

public Optional<WorkstreamState> defaultState() {
    return findState(defaultStateId);
}

public List<WorkstreamState> activeStates() {
    return states.stream()
        .filter(state -> normalized(state.status()).equals("active"))
        .toList();
}

private Optional<WorkstreamState> find(
    String value,
    Function<WorkstreamState, String> selector
) {
    String needle = normalized(value);
    return needle.isEmpty()
        ? Optional.empty()
        : states.stream().filter(state -> normalized(selector.apply(state)).equals(needle)).findFirst();
}

private static String normalized(String value) {
    return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
}
```

- [ ] **Step 4: Add a failing whole-request timeout test**

Configure `httpTimeout(Duration.ofMillis(50))`, have the local HTTP handler accept a connection and delay its response longer than the timeout, then assert the client surfaces an `OperonException` caused by `HttpTimeoutException`.

Run: `cd java && mvn -q -Dtest=OperonClientTest#appliesConfiguredTimeoutToCompletedConnections test`

Expected: FAIL because `HttpUtil` does not set `HttpRequest.timeout`.

- [ ] **Step 5: Thread request timeout through every Java request builder**

Change the shared helper signature and apply the timeout before build:

```java
public static HttpResponse<InputStream> sendJson(
    HttpClient client,
    String method,
    String url,
    Object payload,
    String bearerToken,
    Duration timeout
) throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder()
        .uri(URI.create(url))
        .timeout(timeout);

    if (payload == null) {
        builder.method(method, HttpRequest.BodyPublishers.noBody());
    } else {
        byte[] body = Json.mapper().writeValueAsBytes(payload);
        builder.method(method, HttpRequest.BodyPublishers.ofByteArray(body));
        builder.header("Content-Type", "application/json");
    }
    if (bearerToken != null && !bearerToken.isBlank()) {
        builder.header("Authorization", "Bearer " + bearerToken);
    }
    builder.header("Accept", "application/json");
    return client.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
}
```

Pass `config.getHttpTimeout()` from every `OperonClient` call and from `SelfSigner`, whose constructor receives the timeout. Add `.timeout(config.getHttpTimeout())` to the raw signature-validation request. PAT and session helpers have no configurable timeout, so apply `Config.DEFAULT_HTTP_TIMEOUT` to their shared/direct builders. Token and heartbeat requests already set explicit timeouts and must remain covered.

- [ ] **Step 6: Run the Java quality gate**

Run:

```bash
cd java
mvn test
mvn -DskipTests package
```

Expected: BUILD SUCCESS for both commands.

- [ ] **Step 7: Commit Java state and timeout parity**

```bash
git add java/src/main/java/cloud/operon/sdk/WorkstreamState.java \
  java/src/main/java/cloud/operon/sdk/Workstream.java \
  java/src/main/java/cloud/operon/sdk/internal/HttpUtil.java \
  java/src/main/java/cloud/operon/sdk/signing/SelfSigner.java \
  java/src/main/java/cloud/operon/sdk/OperonClient.java \
  java/src/main/java/cloud/operon/sdk/PatHelpers.java \
  java/src/main/java/cloud/operon/sdk/SessionValidator.java \
  java/src/test/java/cloud/operon/sdk/OperonClientTest.java \
  java/src/test/java/cloud/operon/sdk/PatHelpersTest.java \
  java/src/test/java/cloud/operon/sdk/WorkstreamTest.java
git commit -m "feat(java): add state catalog and request deadlines"
```

### Task 8: Add .NET injectable authentication and operation-token parity

**Files:**
- Create: `dotnet/Operon.Sdk/Auth/TokenNormalizer.cs`
- Modify: `dotnet/Operon.Sdk/Auth/ClientCredentialsTokenProvider.cs`
- Modify: `dotnet/Operon.Sdk/Auth/DecodedClaims.cs`
- Modify: `dotnet/Operon.Sdk/Models/AccessToken.cs`
- Modify: `dotnet/Operon.Sdk/OperonConfig.cs`
- Modify: `dotnet/Operon.Sdk/OperonClient.cs`
- Test: `dotnet/Operon.Sdk.Tests/ConfigTests.cs`
- Create: `dotnet/Operon.Sdk.Tests/TokenNormalizerTests.cs`
- Test: `dotnet/Operon.Sdk.Tests/OperonClientTests.cs`

- [ ] **Step 1: Add failing .NET provider/config tests**

Configure a provider through `new OperonConfig(tokenProvider: provider)` and test provider-only success, complete credentials, no auth, and rejection of each credential-only setting. The stub implements only `ITokenProvider.GetTokenAsync`. Add token normalization tests for blank bearer, all JWT fallbacks, `participant_name`, explicit precedence, nullable versus explicitly empty arrays, opaque bearers, and explicit-versus-fallback expiration.

- [ ] **Step 2: Run focused .NET auth tests and verify they fail**

Run:

```bash
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln \
  --filter 'FullyQualifiedName~ConfigTests|FullyQualifiedName~TokenNormalizerTests'
```

Expected: FAIL because `OperonConfig` requires credentials and `ITokenProvider` requires reset/refresh methods.

- [ ] **Step 3: Split required and optional .NET provider capabilities**

Replace the provider interfaces with:

```csharp
public interface ITokenProvider
{
    Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken);
}

public interface IRefreshableTokenProvider
{
    Task<AccessToken> ForceRefreshAsync(CancellationToken cancellationToken);
}

public interface IResettableTokenProvider
{
    void Clear();
}
```

Make `ClientCredentialsTokenProvider` implement all three. Make `AccessToken.ExpiresAt` nullable, add `ParticipantName`, and make `TenantIds`/`Roles` nullable so the normalizer can distinguish absent arrays from explicit empty arrays.

- [ ] **Step 4: Make `OperonConfig` mode-aware**

Change constructor credentials to nullable optional values and add `ITokenProvider? tokenProvider = null` as the last parameter. Select auth mode before applying `DefaultTokenUri`:

```csharp
var hasProvider = tokenProvider is not null;
var hasCredentialSettings =
    !string.IsNullOrWhiteSpace(clientId) ||
    !string.IsNullOrWhiteSpace(clientSecret) ||
    tokenUri is not null ||
    !string.IsNullOrWhiteSpace(scope) ||
    audience?.Any(value => !string.IsNullOrWhiteSpace(value)) == true;

if (hasProvider && hasCredentialSettings)
{
    throw new ArgumentException(
        "Token provider cannot be used with client credential settings",
        nameof(tokenProvider));
}
if (!hasProvider && (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret)))
{
    throw new ArgumentException("Client ID and client secret are required");
}

TokenProvider = tokenProvider;
TokenUri = hasProvider ? null : EnsureAbsoluteUri(tokenUri ?? DefaultTokenUri, nameof(tokenUri));
```

Expose nullable credential properties and `TokenProvider`.

Remove the separate `ITokenProvider? tokenProvider` parameter from `OperonClient`; provider selection has one public configuration surface:

```csharp
public OperonClient(OperonConfig config, HttpClient? httpClient = null)
{
    _config = config ?? throw new ArgumentNullException(nameof(config));
    _httpClient = httpClient ?? CreateHttpClient(config);
    if (_httpClient.BaseAddress is null)
    {
        _httpClient.BaseAddress = config.BaseUri;
    }

    _tokenProvider = config.TokenProvider
        ?? new ClientCredentialsTokenProvider(config, _httpClient);
    _heartbeatInterval = config.SessionHeartbeatInterval;
    _heartbeatTimeout = config.SessionHeartbeatTimeout;
    _heartbeatUri = config.SessionHeartbeatUri;
}
```

The client-credential provider is constructed only in credential mode. Guard its nullable configuration use with a constructor invariant, and reuse a cached token only when `cached.ExpiresAt is { } expiresAt` and that timestamp exceeds the leeway boundary.

- [ ] **Step 5: Implement .NET token normalization**

Create `TokenNormalizer.Normalize(AccessToken)` and call `DecodedClaims.Decode` for fallback. Use nonblank explicit scalars first, preserve explicit empty arrays, use JWT arrays only when the property is null, and derive `ExpiresAt` from `exp` only when absent.

The returned object must set all fields, including `ParticipantDid`, `ParticipantId`, `ParticipantName`, Workstream/workspace/customer IDs, email/name, tenant IDs, roles, member/session/org IDs, and existing compatibility claims.

- [ ] **Step 6: Run .NET auth tests and verify they pass**

Run the command from Step 2.

Expected: PASS.

- [ ] **Step 7: Add failing .NET token-rotation and DID tests**

Add:

- `SubmitTransactionAsync_UsesOneOperationTokenForSignAndSubmit`;
- `SubmitTransactionAsync_RejectsMissingDidFromCurrentTokenBeforeSigning`;
- `OperationBoundariesObserveProviderTokenRotation`;
- `HeartbeatFallsBackToGetTokenWhenProviderIsNotRefreshable`;
- hash-only/omission/explicit-active-zero assertions on submitted JSON.

Retain or add tests for manual-signature bypass, deterministic raw-payload hashing, negative active-time rejection, state pass-through without `SourceCode`, PAT wire parity, and API status/server-detail preservation.

Use the existing `StubHttpMessageHandler` to capture paths and Authorization headers.

- [ ] **Step 8: Run focused .NET client tests and verify they fail**

Run:

```bash
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln \
  --filter 'FullyQualifiedName~OperonClientTests'
```

Expected: FAIL because `_cachedToken` permanently pins the first provider result and missing DID is checked after entering signing.

- [ ] **Step 9: Remove the client token cache and enforce the operation token**

Delete `_cachedToken`. Make every token boundary call and normalize the provider result:

```csharp
private async Task<AccessToken> TokenAsync(CancellationToken cancellationToken)
{
    var token = TokenNormalizer.Normalize(
        await _tokenProvider.GetTokenAsync(cancellationToken).ConfigureAwait(false));

    _participantDid = TrimOrNull(token.ParticipantDid);
    _workstreamId = TrimOrNull(token.WorkstreamId);
    return token;
}
```

In `SubmitTransactionAsync`, perform enrichment first, call `TokenAsync` once, require `token.ParticipantDid` before `RequestSelfSignatureAsync`, and pass `token.Value` to both sign and submit. Replace metadata rather than retaining stale values.

On heartbeat 401:

```csharp
if (_tokenProvider is IRefreshableTokenProvider refreshable)
{
    await refreshable.ForceRefreshAsync(cancellationToken).ConfigureAwait(false);
}
else
{
    await _tokenProvider.GetTokenAsync(cancellationToken).ConfigureAwait(false);
}
```

Do not retry the failed heartbeat.

- [ ] **Step 10: Run the .NET suite and commit**

Run: `DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln`

Expected: all tests pass.

```bash
git add dotnet/Operon.Sdk/Auth/TokenNormalizer.cs \
  dotnet/Operon.Sdk/Auth/ClientCredentialsTokenProvider.cs \
  dotnet/Operon.Sdk/Auth/DecodedClaims.cs dotnet/Operon.Sdk/Models/AccessToken.cs \
  dotnet/Operon.Sdk/OperonConfig.cs dotnet/Operon.Sdk/OperonClient.cs \
  dotnet/Operon.Sdk.Tests/ConfigTests.cs dotnet/Operon.Sdk.Tests/TokenNormalizerTests.cs \
  dotnet/Operon.Sdk.Tests/OperonClientTests.cs
git commit -m "feat(dotnet): add injectable auth and token lifecycle parity"
```

### Task 9: Add .NET state-catalog parity and remove non-contract route fields

**Files:**
- Modify: `dotnet/Operon.Sdk/Models/WorkstreamState.cs`
- Modify: `dotnet/Operon.Sdk/Models/Workstream.cs`
- Modify: `dotnet/Operon.Sdk/Models/InteractionSummary.cs`
- Modify: `dotnet/Operon.Sdk/Models/WorkstreamInteraction.cs`
- Test: `dotnet/Operon.Sdk.Tests/OperonClientTests.cs`
- Test: `dotnet/Operon.Sdk.Tests/PatHelpersTests.cs`
- Create: `dotnet/Operon.Sdk.Tests/WorkstreamTests.cs`

- [ ] **Step 1: Add failing .NET state and route-surface tests**

Decode the state fixture through both client and PAT fetch paths. Test all helper semantics and mutate the `ActiveStates()` result to prove it is defensive. Add reflection assertions that `FromStateId`, `FromStateLabel`, `ToStateId`, and `ToStateLabel` no longer exist on either interaction model.

- [ ] **Step 2: Run focused tests and verify they fail**

Run:

```bash
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln \
  --filter 'FullyQualifiedName~WorkstreamTests|FullyQualifiedName~PatHelpersTests'
```

Expected: FAIL because fields/helpers are missing and route properties still exist.

- [ ] **Step 3: Implement .NET state fields and helpers**

Add `SourceCode`, `SlaClockStart`, and `SlaClockStop` to `WorkstreamState`. Add these methods to `Workstream`:

```csharp
public WorkstreamState? FindState(string? id) => Find(id, state => state.Id);
public WorkstreamState? FindStateByName(string? name) => Find(name, state => state.Name);
public WorkstreamState? FindStateBySourceCode(string? sourceCode)
    => Find(sourceCode, state => state.SourceCode);
public WorkstreamState? DefaultState() => FindState(DefaultStateId);

public IReadOnlyList<WorkstreamState> ActiveStates()
    => (States ?? Array.Empty<WorkstreamState>())
        .Where(state => string.Equals(state.Status?.Trim(), "active", StringComparison.OrdinalIgnoreCase))
        .Select(state => new WorkstreamState
        {
            Id = state.Id,
            Name = state.Name,
            Status = state.Status,
            SourceCode = state.SourceCode,
            SlaClockStart = state.SlaClockStart,
            SlaClockStop = state.SlaClockStop
        })
        .ToArray();

private WorkstreamState? Find(string? value, Func<WorkstreamState, string?> selector)
{
    var needle = value?.Trim();
    return string.IsNullOrEmpty(needle)
        ? null
        : (States ?? Array.Empty<WorkstreamState>())
            .FirstOrDefault(state => string.Equals(
                selector(state)?.Trim(),
                needle,
                StringComparison.OrdinalIgnoreCase));
}
```

- [ ] **Step 4: Remove the four .NET-only route properties**

Delete `FromStateId`, `FromStateLabel`, `ToStateId`, and `ToStateLabel` from both `InteractionSummary` and `WorkstreamInteraction`. Do not add aliases.

- [ ] **Step 5: Run .NET tests and package build**

Run:

```bash
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet pack dotnet/Operon.Sdk/Operon.Sdk.csproj \
  --configuration Release --no-restore
```

Expected: tests pass and a package is produced under `dotnet/Operon.Sdk/bin/Release`.

- [ ] **Step 6: Commit .NET state parity**

```bash
git add dotnet/Operon.Sdk/Models/WorkstreamState.cs \
  dotnet/Operon.Sdk/Models/Workstream.cs \
  dotnet/Operon.Sdk/Models/InteractionSummary.cs \
  dotnet/Operon.Sdk/Models/WorkstreamInteraction.cs \
  dotnet/Operon.Sdk.Tests/OperonClientTests.cs \
  dotnet/Operon.Sdk.Tests/PatHelpersTests.cs \
  dotnet/Operon.Sdk.Tests/WorkstreamTests.cs
git commit -m "feat(dotnet): add state catalog and remove route fields"
```

### Task 10: Add Rust injectable authentication and safe configuration

**Files:**
- Modify: `rust/operon-sdk/src/config.rs`
- Modify: `rust/operon-sdk/src/auth/token_provider.rs`
- Modify: `rust/operon-sdk/src/auth/mod.rs`
- Modify: `rust/operon-sdk/src/client.rs`
- Modify: `rust/operon-sdk/src/lib.rs`
- Test: `rust/operon-sdk/tests/config.rs`
- Test: `rust/operon-sdk/tests/token_provider.rs`
- Test: `rust/operon-sdk/tests/client.rs`

- [ ] **Step 1: Add failing Rust configuration/provider tests**

Add a `StaticProvider` using `async_trait` and configure it with `.token_provider(Arc::new(provider))`. Test provider-only success, complete credentials, every mixed field, no-auth failure, malformed base/token/heartbeat URLs as `ConfigError::InvalidUrl`, blank tokens, JWT fallback, `participant_name`, explicit precedence, absent scalar/list fallback, `Some(vec![])` collection precedence, opaque bearers, and explicit-versus-`exp` expiration.

- [ ] **Step 2: Run Rust config/provider tests and verify they fail**

Run: `cd rust/operon-sdk && cargo test --test config --test token_provider`

Expected: FAIL because only client credentials are supported and URL setters panic.

- [ ] **Step 3: Define the async Rust provider contract**

Use the existing `async-trait` dependency:

```rust
#[async_trait]
pub trait TokenProvider: Send + Sync {
    async fn token(&self) -> Result<AccessToken, OperonError>;

    async fn force_refresh(&self) -> Result<AccessToken, OperonError> {
        self.token().await
    }

    async fn clear(&self) {}
}
```

Implement it for `ClientCredentialsTokenProvider`. Change `AccessToken.expires_at` to `Option<DateTime<Utc>>`, add `participant_name`, and change tenant IDs/roles to `Option<Vec<String>>` so absence differs from explicit empty.

Export `TokenProvider`, `AccessToken`, and normalization through `auth/mod.rs` and `lib.rs`.

- [ ] **Step 4: Make Rust configuration parsing fallible and mode-aware**

Store raw URL strings in `OperonConfigBuilder`; parse only in `build()`. Add:

```rust
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing field: {0}")]
    MissingField(&'static str),
    #[error("invalid {field} URL {value}: {source}")]
    InvalidUrl {
        field: &'static str,
        value: String,
        #[source]
        source: url::ParseError,
    },
    #[error("token provider cannot be used with client credential settings")]
    MixedAuthentication,
    #[error("unsupported signing algorithm {0}")]
    UnsupportedSigningAlgorithm(String),
}
```

Add `token_provider: Option<Arc<dyn TokenProvider>>` to the built config and use a manual `Debug` implementation that reports whether a provider exists without requiring provider implementations to implement `Debug`. Change built `token_url`, `client_id`, and `client_secret` to `Option` values: all three are `Some` in credential mode and `None` in provider mode. `ClientCredentialsTokenProvider::new` accepts only the validated credential-mode values, while `OperonClient::new` constructs it only when `token_provider` is absent. In provider mode reject explicit client ID, secret, token URL, scope, or nonempty audience. In credential mode require credentials and fill the default token URL.

- [ ] **Step 5: Implement Rust token normalization**

Add `normalize_access_token` with the same precedence rules. Use `Option<Vec<String>>` directly so `Some(vec![])` wins over JWT values. Trim all strings/list entries and derive `expires_at` from `exp` when absent. Reject a blank `value`. Preserve and normalize existing compatibility metadata (`channel_id`, `client_id`, `authorized_party`, and `exp`) in addition to the canonical fields, and set `channel_id` to the normalized workstream value.

- [ ] **Step 6: Run Rust config/provider tests and verify they pass**

Run: `cd rust/operon-sdk && cargo test --test config --test token_provider`

Expected: PASS.

- [ ] **Step 7: Add failing Rust operation-token tests**

Add a rotating-provider test asserting sign and submit use the same final bearer, a stale-DID test asserting no sign request, heartbeat fallback coverage, and hash-only/optional-omission/explicit-active-zero assertions. Retain or add manual-signature bypass, deterministic raw-payload hashing, negative active-time rejection, caller-state pass-through without `source_code`, PAT wire parity, and structured API-error assertions.

- [ ] **Step 8: Make `OperonClient` provider-agnostic and current-token safe**

Store `Arc<dyn TokenProvider>` instead of `Arc<ClientCredentialsTokenProvider>`. Build a client-credential provider only when config has no injected provider. Normalize on every `token_with_context` call and replace the entire `ClientContext`.

Before self-signing:

```rust
let participant_did = trim_opt(token.participant_did.clone()).ok_or_else(|| {
    OperonError::validation("participant DID unavailable on access token")
})?;
```

Use `token.value` for both signing and transaction submission. Make heartbeat accept `&dyn TokenProvider`; its default `force_refresh` provides fallback behavior.

- [ ] **Step 9: Run Rust tests, format, lint, and commit**

Run:

```bash
cd rust/operon-sdk
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
```

Expected: all commands pass.

```bash
git add rust/operon-sdk/src/config.rs rust/operon-sdk/src/auth/token_provider.rs \
  rust/operon-sdk/src/auth/mod.rs rust/operon-sdk/src/client.rs rust/operon-sdk/src/lib.rs \
  rust/operon-sdk/tests/config.rs rust/operon-sdk/tests/token_provider.rs \
  rust/operon-sdk/tests/client.rs
git commit -m "feat(rust): add injectable auth and safe configuration"
```

### Task 11: Add Rust state-catalog and runtime parity

**Files:**
- Modify: `rust/operon-sdk/src/models/mod.rs:831-900`
- Modify: `rust/operon-sdk/src/client.rs:470-750`
- Test: `rust/operon-sdk/tests/client.rs`
- Test: `rust/operon-sdk/tests/pat.rs`

- [ ] **Step 1: Add failing Rust state tests**

Decode state fields through both client and PAT fetch paths. Test all helper semantics, first-match order, default behavior, and that `active_states()` returns cloned values that cannot mutate `Workstream.states`.

- [ ] **Step 2: Add failing forced-reload and immediate-heartbeat tests**

For reload, return no matching interaction on the first catalog responses and the requested interaction on the second. Assert two `/v1/interactions` fetches and successful submission. For heartbeat, configure a long interval, initialize, wait only a short bounded duration, and assert one heartbeat was already sent.

Run: `cd rust/operon-sdk && cargo test --test client --test pat`

Expected: FAIL because state fields/helpers are missing, `reload_reference_data` exits when cache is populated, and heartbeat sleeps before its first call.

- [ ] **Step 3: Implement Rust state fields and helper methods**

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkstreamState {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(rename = "sourceCode", default, skip_serializing_if = "Option::is_none")]
    pub source_code: Option<String>,
    #[serde(rename = "slaClockStart", default)]
    pub sla_clock_start: bool,
    #[serde(rename = "slaClockStop", default)]
    pub sla_clock_stop: bool,
}

impl Workstream {
    pub fn find_state(&self, id: &str) -> Option<&WorkstreamState> {
        self.find_by(id, |state| &state.id)
    }

    pub fn find_state_by_name(&self, name: &str) -> Option<&WorkstreamState> {
        self.find_by(name, |state| &state.name)
    }

    pub fn find_state_by_source_code(&self, source_code: &str) -> Option<&WorkstreamState> {
        self.find_by(source_code, |state| state.source_code.as_deref().unwrap_or(""))
    }

    pub fn default_state(&self) -> Option<&WorkstreamState> {
        self.default_state_id.as_deref().and_then(|id| self.find_state(id))
    }

    pub fn active_states(&self) -> Vec<WorkstreamState> {
        self.states
            .iter()
            .filter(|state| normalized(state.status.as_deref().unwrap_or("")) == "active")
            .cloned()
            .collect()
    }

    fn find_by<'a, F>(&'a self, value: &str, selector: F) -> Option<&'a WorkstreamState>
    where
        F: Fn(&WorkstreamState) -> &str,
    {
        let needle = normalized(value);
        (!needle.is_empty())
            .then(|| self.states.iter().find(|state| normalized(selector(state)) == needle))
            .flatten()
    }
}
```

Use `trim().to_lowercase()` for the private `normalized` helper.

- [ ] **Step 4: Separate ensure-load from forced reload**

Keep the cache check only in `ensure_reference_data`. Make `reload_reference_data` always acquire the lock, fetch both catalogs, hydrate, and replace both caches. Recheck is allowed only to coalesce concurrent initial loads, not to suppress an explicit reload after a miss.

- [ ] **Step 5: Send the first Rust heartbeat immediately**

Inside the spawned task, call `heartbeat_once` once before entering the `select!` loop. Continue sleeping between later heartbeats and do not immediately retry a 401.

- [ ] **Step 6: Run Rust quality and package checks**

Run:

```bash
cd rust/operon-sdk
cargo fmt
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
cargo package --allow-dirty
```

Expected: all commands pass and Cargo reports a valid package.

- [ ] **Step 7: Commit Rust state/runtime parity**

```bash
git add rust/operon-sdk/src/models/mod.rs rust/operon-sdk/src/client.rs \
  rust/operon-sdk/tests/client.rs rust/operon-sdk/tests/pat.rs
git commit -m "feat(rust): add state catalog and runtime parity"
```

### Task 12: Coordinate `1.4.2` package metadata and documentation

**Files:**
- Modify: `go/version/version.go`
- Modify: `go/version/version_test.go`
- Modify: `node/package.json`
- Modify: `node/package-lock.json`
- Modify: `python/operon_sdk/pyproject.toml`
- Modify: `java/pom.xml`
- Modify: `dotnet/Operon.Sdk/Operon.Sdk.csproj`
- Modify: `rust/operon-sdk/Cargo.toml`
- Modify: `rust/operon-sdk/Cargo.lock`
- Modify: `README.md`
- Modify: `CHANGELOG.md`
- Modify: `go/README.md`
- Modify: `docs/go/transactions.md`
- Modify: `node/README.md`
- Modify: `python/README.md`
- Modify: `python/operon_sdk/README.md`
- Modify: `java/README.md`
- Modify: `dotnet/README.md`
- Modify: `rust/README.md`
- Modify: `rust/operon-sdk/README.md`

- [ ] **Step 1: Set every package version to `1.4.2`**

Apply these exact values:

```text
go/version/version.go: buildVersion = "v1.4.2"
go/version/version_test.go: expected "v1.4.2"
node/package.json and package-lock.json: "version": "1.4.2"
python/operon_sdk/pyproject.toml: version = "1.4.2"
java/pom.xml project version: 1.4.2
dotnet/Operon.Sdk/Operon.Sdk.csproj: <Version>1.4.2</Version>
rust/operon-sdk/Cargo.toml package version: 1.4.2
rust/operon-sdk/Cargo.lock operon-sdk package version: 1.4.2
```

Use `cd node && npm install --package-lock-only --ignore-scripts` to refresh the Node lockfile. Use `cd rust/operon-sdk && cargo check` to refresh the Rust lockfile package entry.

- [ ] **Step 2: Make first-publication package metadata complete**

In `node/package.json`, pin public publication to the primary registry:

```json
"publishConfig": {
  "access": "public",
  "registry": "https://registry.npmjs.org/"
}
```

Replace the current Python package discovery tables in `python/operon_sdk/pyproject.toml`. The manifest lives inside the package directory, so map the public package explicitly and list its two subpackages:

```toml
[tool.setuptools]
packages = ["operon_sdk", "operon_sdk.auth", "operon_sdk.models"]
package-dir = { operon_sdk = "." }
```

In `dotnet/Operon.Sdk/Operon.Sdk.csproj`, add NuGet metadata and package the existing .NET README:

```xml
<PackageId>Operon.Sdk</PackageId>
<Authors>Operon Cloud</Authors>
<Description>Official Operon SDK for .NET applications</Description>
<PackageLicenseExpression>Apache-2.0</PackageLicenseExpression>
<PackageProjectUrl>https://operon.cloud</PackageProjectUrl>
<RepositoryUrl>https://github.com/operon-cloud/operon-sdk</RepositoryUrl>
<RepositoryType>git</RepositoryType>
<PackageReadmeFile>README.md</PackageReadmeFile>
```

```xml
<ItemGroup>
  <None Include="../README.md" Pack="true" PackagePath="/" />
</ItemGroup>
```

In `java/pom.xml`, add source-control metadata:

```xml
<scm>
    <connection>scm:git:https://github.com/operon-cloud/operon-sdk.git</connection>
    <developerConnection>scm:git:ssh://git@github.com/operon-cloud/operon-sdk.git</developerConnection>
    <url>https://github.com/operon-cloud/operon-sdk/tree/main</url>
</scm>
```

Add a Maven `release` profile that creates the source/Javadoc artifacts, signs every deployed artifact, and publishes through the Central Portal. Keep this profile out of ordinary test/package commands:

```xml
<profiles>
    <profile>
        <id>release</id>
        <build>
            <plugins>
                <plugin>
                    <groupId>org.apache.maven.plugins</groupId>
                    <artifactId>maven-source-plugin</artifactId>
                    <version>3.4.0</version>
                    <executions>
                        <execution>
                            <id>attach-sources</id>
                            <goals><goal>jar-no-fork</goal></goals>
                        </execution>
                    </executions>
                </plugin>
                <plugin>
                    <groupId>org.apache.maven.plugins</groupId>
                    <artifactId>maven-javadoc-plugin</artifactId>
                    <version>3.12.0</version>
                    <executions>
                        <execution>
                            <id>attach-javadocs</id>
                            <goals><goal>jar</goal></goals>
                        </execution>
                    </executions>
                </plugin>
                <plugin>
                    <groupId>org.apache.maven.plugins</groupId>
                    <artifactId>maven-gpg-plugin</artifactId>
                    <version>3.2.8</version>
                    <executions>
                        <execution>
                            <id>sign-artifacts</id>
                            <phase>verify</phase>
                            <goals><goal>sign</goal></goals>
                            <configuration><bestPractices>true</bestPractices></configuration>
                        </execution>
                    </executions>
                </plugin>
                <plugin>
                    <groupId>org.sonatype.central</groupId>
                    <artifactId>central-publishing-maven-plugin</artifactId>
                    <version>0.9.0</version>
                    <extensions>true</extensions>
                    <configuration>
                        <publishingServerId>central</publishingServerId>
                        <autoPublish>true</autoPublish>
                        <waitUntil>published</waitUntil>
                    </configuration>
                </plugin>
            </plugins>
        </build>
    </profile>
</profiles>
```

Do not put Central credentials or GPG passphrases in `pom.xml`; Maven reads the Central user token from server ID `central` in the release account's `settings.xml`, and the GPG plugin reads signing credentials from the release environment.

- [ ] **Step 3: Replace the unreleased changelog with a `v1.4.2` release section**

Date the release with the actual execution date. Describe the shared injected-provider/token-normalization contract, one operation token, current-token DID guard, hash-only payloads, state catalog/helpers, active time, movement constants, and bounded runtime corrections. Delete the false claim that all SDKs expose movement route fields and state that the .NET-only fields were removed.

- [ ] **Step 4: Update root and language documentation**

Set every consumer install command and version badge to `1.4.2`. Each language README must contain:

- one client-credentials construction example;
- one injected-provider example using that language's final public interface;
- a statement that provider implementations own token caching/refresh;
- the one-token sign-and-submit guarantee;
- hash-only wire behavior;
- one `sourceCode` to `stateId` Workstream lookup example;
- active-time and movement usage where those APIs are documented.

Do not add RAED types or suggest sending `sourceCode` in a transaction.

- [ ] **Step 5: Scan for stale consumer versions and forbidden fields**

Run:

```bash
rg -n '1\.3\.0|1\.4\.0|1\.4\.1' README.md go/README.md docs/go \
  node/README.md python/README.md python/operon_sdk/README.md \
  java/README.md dotnet/README.md rust/README.md rust/operon-sdk/README.md
rg -n 'payloadData|sourceResourceType|sourceResourceId' go node/src python/operon_sdk \
  java/src/main dotnet/Operon.Sdk rust/operon-sdk/src
rg -n 'FromStateId|FromStateLabel|ToStateId|ToStateLabel' dotnet/Operon.Sdk
```

Expected: the version scan prints nothing; source-resource and removed .NET route scans print nothing. The `payloadData` scan may report only local base64 decoder error text; inspect those lines and confirm no transaction request serializer contains that key.

- [ ] **Step 6: Review the release documentation diff**

Run: `git diff --check && git diff -- README.md CHANGELOG.md go/README.md docs/go node/README.md python java/README.md dotnet/README.md rust`

Expected: no whitespace errors; all install examples and provider APIs match implemented names.

- [ ] **Step 7: Commit coordinated release metadata**

```bash
git add go/version/version.go go/version/version_test.go node/package.json node/package-lock.json \
  python/operon_sdk/pyproject.toml java/pom.xml dotnet/Operon.Sdk/Operon.Sdk.csproj \
  rust/operon-sdk/Cargo.toml rust/operon-sdk/Cargo.lock README.md CHANGELOG.md \
  go/README.md docs/go/transactions.md node/README.md python/README.md \
  python/operon_sdk/README.md java/README.md dotnet/README.md \
  rust/README.md rust/operon-sdk/README.md
git commit -m "chore: prepare coordinated sdk v1.4.2 release"
```

### Task 13: Run the full cross-language verification and inspect artifacts

**Files:**
- No source changes expected.
- Generated package artifacts must remain ignored or be deleted after inspection.

- [ ] **Step 1: Verify the worktree and release diff**

Run:

```bash
git status --short
git diff go/v1.4.1..HEAD --check
git log --oneline --decorate go/v1.4.1..HEAD
```

Expected: clean worktree, no diff-check errors, and the planned language/release commits are visible.

- [ ] **Step 2: Verify Go**

Run:

```bash
cd go
go mod tidy
git diff --exit-code go.mod go.sum
go test ./... -count=1
go vet ./...
test -z "$(gofmt -l .)"
```

Expected: no dependency diff and all checks pass.

- [ ] **Step 3: Verify Node and inspect the npm tarball**

Run:

```bash
cd node
npm ci
npm test
npm run lint
npm run build
npm pack --dry-run
```

Expected: all checks pass; dry-run reports version `1.4.2`, includes `dist`, and excludes source tests/secrets.

- [ ] **Step 4: Verify Python and inspect distributions**

Run:

```bash
cd python/operon_sdk
test -x .venv/bin/python || python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]' build twine
.venv/bin/python -m pytest -q
.venv/bin/python -m black --check .
.venv/bin/python -m isort --check-only .
.venv/bin/python -m mypy .
rm -rf build dist
find . -maxdepth 1 -type d -name '*.egg-info' -exec rm -rf {} +
.venv/bin/python -m build
.venv/bin/python -m twine check dist/*
unzip -l dist/operon_sdk-1.4.2-py3-none-any.whl | \
  rg 'operon_sdk/(client.py|config.py|auth/token_provider.py|models/__init__.py)'
```

Expected: all checks pass; wheel and source distribution are `1.4.2`; the wheel contains all four representative package paths.

- [ ] **Step 5: Verify Java and inspect Maven output**

Run:

```bash
cd java
mvn clean verify -Prelease
jar tf target/operon-sdk-1.4.2.jar | sed -n '1,40p'
ls -1 target/operon-sdk-1.4.2.jar \
  target/operon-sdk-1.4.2-sources.jar \
  target/operon-sdk-1.4.2-javadoc.jar \
  target/operon-sdk-1.4.2*.asc
```

Expected: BUILD SUCCESS; the JAR contains `cloud/operon/sdk` classes; source, Javadoc, and signed artifacts exist.

- [ ] **Step 6: Verify .NET and inspect the NuGet package**

Run:

```bash
DOTNET_ROLL_FORWARD=Major dotnet restore operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln --no-restore
DOTNET_ROLL_FORWARD=Major dotnet pack dotnet/Operon.Sdk/Operon.Sdk.csproj \
  --configuration Release --no-restore
unzip -p dotnet/Operon.Sdk/bin/Release/Operon.Sdk.1.4.2.nupkg Operon.Sdk.nuspec
```

Expected: tests pass and the nuspec reports version `1.4.2`.

- [ ] **Step 7: Verify Rust and inspect the crate**

Run:

```bash
cd rust/operon-sdk
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
cargo package
```

Expected: all checks pass and Cargo packages `operon-sdk v1.4.2`.

- [ ] **Step 8: Recheck repository cleanliness**

Run: `git status --short`

Expected: no tracked changes. Remove only ignored/generated local package artifacts; do not alter source to make the tree clean.

### Task 14: Tag, publish, and verify the coordinated release

**Files:**
- No source changes.
- This task requires repository push access and registry credentials.

- [ ] **Step 1: Confirm all target versions and tags are unused**

Run:

```bash
git fetch origin --tags
git ls-remote --tags origin \
  refs/tags/v1.4.2 refs/tags/go/v1.4.2 refs/tags/node/v1.4.2 \
  refs/tags/python/v1.4.2 refs/tags/java/v1.4.2 \
  refs/tags/dotnet/v1.4.2 refs/tags/rust/v1.4.2
test "$(curl -sS -o /dev/null -w '%{http_code}' \
  'https://registry.npmjs.org/@operoncloud%2Foperon-sdk/1.4.2')" = 404
test "$(curl -sS -o /dev/null -w '%{http_code}' \
  'https://pypi.org/pypi/operon-sdk/1.4.2/json')" = 404
test "$(curl -sS -o /dev/null -w '%{http_code}' \
  'https://repo1.maven.org/maven2/cloud/operon/operon-sdk/1.4.2/operon-sdk-1.4.2.pom')" = 404
test "$(curl -sS -o /dev/null -w '%{http_code}' \
  'https://api.nuget.org/v3-flatcontainer/operon.sdk/1.4.2/operon.sdk.1.4.2.nupkg')" = 404
cargo info operon-sdk@1.4.2
npm whoami
npm org ls operoncloud
test -n "$TWINE_USERNAME" && test -n "$TWINE_PASSWORD"
test -n "$NUGET_API_KEY"
gpg --list-secret-keys
(cd java && mvn help:effective-settings -DshowPasswords=false) | rg '<id>central</id>'
test -f "$HOME/.cargo/credentials.toml" || test -f "$HOME/.cargo/credentials"
```

Expected before release: no remote tag lines; every registry endpoint reports `1.4.2` absent; all five publishing credentials are available. `cargo info` must report that exact version absent; any registry access-policy error is a failed preflight, not proof of absence. If any tag or package exists, stop; never move or overwrite it.

- [ ] **Step 2: Create all annotated tags on one commit**

Run:

```bash
release_commit="$(git rev-parse HEAD)"
for tag in v1.4.2 go/v1.4.2 node/v1.4.2 python/v1.4.2 java/v1.4.2 dotnet/v1.4.2 rust/v1.4.2; do
  git tag -a "$tag" "$release_commit" -m "Operon SDK $tag"
done
for tag in v1.4.2 go/v1.4.2 node/v1.4.2 python/v1.4.2 java/v1.4.2 dotnet/v1.4.2 rust/v1.4.2; do
  test "$(git rev-list -n 1 "$tag")" = "$release_commit"
done
```

Expected: both loops exit zero and all seven tags resolve to the same SHA.

- [ ] **Step 3: Push only the inspected release commit**

Run:

```bash
git push origin HEAD:main
```

Expected: the release commit is accepted on `main`; all seven release tags remain local.

- [ ] **Step 4: Publish Node, Python, Java, .NET, and Rust artifacts**

Run only from the inspected release commit with registry credentials loaded:

```bash
(cd node && npm publish --access public)
(cd python/operon_sdk && .venv/bin/python -m twine upload dist/operon_sdk-1.4.2*)
(cd java && mvn -Prelease -DskipTests deploy)
DOTNET_ROLL_FORWARD=Major dotnet nuget push \
  dotnet/Operon.Sdk/bin/Release/Operon.Sdk.1.4.2.nupkg \
  --api-key "$NUGET_API_KEY" \
  --source https://api.nuget.org/v3/index.json
(cd rust/operon-sdk && cargo publish --locked)
```

Expected: each registry accepts version `1.4.2`. Maven uses Central server ID `central`, validates the signed bundle, publishes it, and waits for published status. npm/PyPI credentials, `NUGET_API_KEY`, Maven Central/GPG credentials, and Cargo credentials must already be configured in the release environment.

If one registry fails before accepting the artifact, fix credentials or transport and retry that registry. If a registry accepts an incorrect artifact, do not overwrite it or move tags; correct forward with a new coordinated patch release.

- [ ] **Step 5: Push the coordinated tags after all non-Go publications succeed**

Run:

```bash
git push origin v1.4.2 go/v1.4.2 node/v1.4.2 python/v1.4.2 \
  java/v1.4.2 dotnet/v1.4.2 rust/v1.4.2
```

Expected: all seven new tags are accepted without force. The Go module tag is now visible to the module proxy.

- [ ] **Step 6: Verify exact versions from public resolution endpoints**

Run:

```bash
GOPROXY=https://proxy.golang.org go list -m -json \
  github.com/operon-cloud/operon-sdk/go@v1.4.2
npm view @operoncloud/operon-sdk@1.4.2 version dist.tarball
python/operon_sdk/.venv/bin/python -m pip index versions operon-sdk
curl -fsSL \
  https://repo1.maven.org/maven2/cloud/operon/operon-sdk/1.4.2/operon-sdk-1.4.2.pom \
  | sed -n '1,30p'
curl -fsSI \
  https://api.nuget.org/v3-flatcontainer/operon.sdk/1.4.2/operon.sdk.1.4.2.nupkg
cargo info operon-sdk@1.4.2
```

Expected: Go reports `v1.4.2`; npm reports `1.4.2`; PyPI lists `1.4.2`; Maven and NuGet return success; Cargo reports `operon-sdk 1.4.2`. Allow normal Maven Central and Go proxy propagation time, but do not call the release complete until every endpoint resolves.

- [ ] **Step 7: Record final release evidence**

Run:

```bash
git status --short --branch
git show --no-patch --oneline HEAD
for tag in v1.4.2 go/v1.4.2 node/v1.4.2 python/v1.4.2 java/v1.4.2 dotnet/v1.4.2 rust/v1.4.2; do
  printf '%s %s\n' "$tag" "$(git rev-list -n 1 "$tag")"
done
```

Expected: clean `main`, the coordinated release commit at HEAD, and one identical SHA for all tags.
