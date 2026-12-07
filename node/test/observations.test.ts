import { expect, test, vi } from 'vitest';

import { ApiError, fetchWorkstreamParticipants, OperonClient, statesForSystem, ValidationError } from '../src/index.js';

test('submits typed observations and reads configuration and receipts with the scoped bearer', async () => {
  const event = {
    sourceEventId: 'evt-1',
    caseCorrelationId: 'case-1',
    occurredAt: '2026-12-01T14:09:00Z'
  };
  const receipt = {
    receiptId: 'r-1', sourceEventId: 'evt-1', caseCorrelationId: 'case-1',
    status: 'accepted', acceptedAt: event.occurredAt
  };
  const config = {
    workstreamId: 'scope', operationMode: 'observation',
    capabilities: { movements: true, assignments: true, decisions: true, risks: false, slaTracking: true },
    states: [{ sourceCode: 'REVIEW', sourceName: 'Review', displayName: 'In review' }],
    movementReasons: [], decisionTypes: [], decisionReasons: []
  };
  const fetchImpl = vi.fn()
    .mockResolvedValueOnce(Response.json({ ...config, operationMode: undefined, name: 'Review', systems: [], resources: [] }))
    .mockResolvedValueOnce(Response.json(receipt, { status: 202 }))
    .mockResolvedValueOnce(Response.json(receipt, { status: 202 }))
    .mockResolvedValueOnce(Response.json(receipt, { status: 202 }))
    .mockResolvedValueOnce(Response.json({ ...receipt, status: 'published' }))
    .mockResolvedValueOnce(Response.json({ code: 'conflict', message: 'Conflicting event' }, { status: 409 }));
  const client = new OperonClient({
    baseUrl: 'https://example.test/client-api',
    tokenProvider: { token: async () => ({ accessToken: 'bearer', workstreamId: 'scope' }) },
    fetchImpl
  });

  const movement = { ...event, sourceSequence: 0, state: { sourceCode: 'REVIEW' } };
  const assignment = { ...event, operation: 'clear' as const };
  const decision = { ...event, decision: { sourceCode: 'APPROVED' }, reason: { sourceName: 'Clinical' } };
  expect(await client.getObservationConfiguration()).toEqual({ ...config, systems: [] });
  expect((await client.submitMovement(movement)).receiptId).toBe('r-1');
  await client.submitAssignment(assignment);
  await client.submitDecision(decision, 'other');
  expect((await client.getObservationReceipt('r/1')).status).toBe('published');
  await expect(client.submitMovement(movement)).rejects.toBeInstanceOf(ApiError);

  const calls = fetchImpl.mock.calls.map(([url, init]) => ({
    path: new URL(url).pathname, method: init.method, authorization: init.headers.get('Authorization'),
    body: init.body ? JSON.parse(init.body) : null
  }));
  const base = '/client-api/v2/workstreams/';
  expect(calls.map(call => [call.method, call.path])).toEqual([
    ['GET', base + 'scope/configuration'],
    ['POST', base + 'scope/movements'],
    ['POST', base + 'scope/assignments'],
    ['POST', base + 'other/decisions'],
    ['GET', base + 'scope/receipts/r%2F1'],
    ['POST', base + 'scope/movements']
  ]);
  expect(calls.slice(1, 4).map(call => call.body)).toEqual([movement, assignment, decision]);
  expect(calls.every(call => call.authorization === 'Bearer bearer')).toBe(true);
  await client.close();
});

test('preserves int64 observation sequences and rejects rounded JavaScript numbers', async () => {
  const fetchImpl = vi.fn().mockResolvedValue(Response.json({ receiptId: 'r' }, { status: 202 }));
  const client = new OperonClient({
    tokenProvider: { token: async () => ({ accessToken: 'bearer', workstreamId: 'scope' }) },
    fetchImpl
  });
  const movement = {
    sourceEventId: 'evt', caseCorrelationId: 'case', occurredAt: new Date('2026-12-01T14:09:00Z'),
    sourceSequence: 9223372036854775807n, state: { sourceCode: 'REVIEW' }
  };
  await client.submitMovement(movement);
  expect(fetchImpl.mock.calls[0][1].body).toContain('"sourceSequence":9223372036854775807');
  expect(fetchImpl.mock.calls[0][1].body).toContain('"occurredAt":"2026-12-01T14:09:00.000Z"');
  await expect(client.submitMovement({ ...movement, sourceSequence: Number(movement.sourceSequence) }))
    .rejects.toThrow('safe integer or bigint');
  expect(fetchImpl).toHaveBeenCalledTimes(1);
  await client.close();
});

test('submits flat events with exact wire fields and preserves platform errors', async () => {
  const event = { eventCorrelationId: 'evt', caseCorrelationId: 'case', occurredAt: '2026-12-01T09:09:00-05:00' };
  const receipt = { receiptId: 'receipt/1', sourceEventId: 'evt', caseCorrelationId: 'case', acceptedAt: '2026-12-01T14:09:00Z', status: 'accepted' };
  const accessToken = `header.${Buffer.from(JSON.stringify({ workstream_id: 'ws/demo', source_did: 'did:example:client' })).toString('base64url')}.sig`;
  const fetchImpl = vi.fn()
    .mockResolvedValueOnce(Response.json({ access_token: accessToken, expires_in: 300 }))
    .mockImplementation(async () => Response.json(receipt, { status: 201 }));
  const client = new OperonClient({
    baseUrl: 'https://example.test/gateway/client-api',
    tokenUrl: 'https://auth.example.test/oauth2/token',
    clientId: 'test-client', clientSecret: 'secret', fetchImpl
  });

  const movement = { ...event, stateCode: 'REVIEW', stateId: 'state-1', actorResourceId: 'person', activeTimeSeconds: 0 };
  const assignment = { ...event, queueOperation: 'clear', assigneeOperation: 'set', assigneeResourceId: 'reviewer' } as const;
  const decision = { ...event, decisionCode: 'RAW_APPROVED', childId: 'line-1', activeTimeSeconds: 9223372036854775807n };
  expect(await client.submitFlatMovement(movement)).toEqual(receipt);
  await client.submitFlatAssignment(assignment);
  await client.submitFlatDecision(decision);
  const caseDecision = { ...event, decisionTypeId: 'decision-1' };
  await client.submitFlatDecision(caseDecision);

  const [token, ...writes] = fetchImpl.mock.calls;
  expect(token[0]).toBe('https://auth.example.test/oauth2/token');
  expect(writes.map(([url]) => new URL(url).pathname)).toEqual(
    ['movements', 'assignments', 'decisions', 'decisions'].map(route => `/gateway/client-api/v2/workstreams/ws%2Fdemo/${route}`)
  );
  expect(writes.every(([, init]) => init.method === 'POST' && init.headers.get('Authorization') === `Bearer ${accessToken}`)).toBe(true);
  expect(JSON.parse(writes[0][1].body)).toEqual(movement);
  expect(JSON.parse(writes[1][1].body)).toEqual(assignment);
  expect(writes[2][1].body).toContain('"activeTimeSeconds":9223372036854775807');
  const { activeTimeSeconds: _duration, ...decisionFields } = decision;
  const parsedDecision = JSON.parse(writes[2][1].body);
  delete parsedDecision.activeTimeSeconds;
  expect(parsedDecision).toEqual(decisionFields);
  expect(JSON.parse(writes[3][1].body)).toEqual(caseDecision);

  fetchImpl.mockResolvedValueOnce(Response.json({ ...receipt, status: 'failed', failureCode: 'PUBLISH_FAILED' }));
  expect(await client.getObservationReceipt(receipt.receiptId)).toMatchObject({ status: 'failed', failureCode: 'PUBLISH_FAILED' });
  expect(fetchImpl.mock.lastCall?.[0]).toContain('receipts/receipt%2F1');
  fetchImpl.mockResolvedValueOnce(Response.json({
    code: 'SOURCE_DID_REQUIRED', message: 'Source DID is required', request_id: 'req-1', details: { scope: 'workstream' }
  }, { status: 403 }));
  await expect(client.submitFlatDecision(caseDecision)).rejects.toMatchObject({
    name: 'ApiError', status: 403, code: 'SOURCE_DID_REQUIRED', message: 'Source DID is required',
    requestId: 'req-1', details: { scope: 'workstream' }
  });
  await client.close();
});

test('creates and reports case events with optional exact IDs, external parties and tags', async () => {
  const fetchImpl = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => Response.json({
    receiptId: 'receipt/1', sourceEventId: 'generated', caseId: 'platform',
    caseCorrelationId: 'case', acceptedAt: '2026-12-07T15:00:00Z', status: 'accepted'
  }, { status: 201 }));
  const client = new OperonClient({
    baseUrl: 'https://example.test/client-api',
    tokenProvider: { token: async () => ({ accessToken: 'bearer', workstreamId: 'scope' }) },
    fetchImpl
  });
  const ws = client.workstream();
  const event = {
    caseCorrelationId: 'case', occurredAt: '2026-12-07T15:00:00Z',
    actorExternalId: 'user-17', actorName: 'Daniel Brooks', activeTimeSeconds: 0
  };
  const movement = { ...event, stateCode: 'DRAFT', stateName: 'Draft' };
  const assignment = {
    ...event, queueOperation: 'set', queueExternalId: 'queue-1', queueName: 'Review',
    assigneeOperation: 'set', assigneeExternalId: 'user-31', assigneeName: 'Elena Ruiz'
  } as const;
  const decision = { ...event, decisionCode: 'APPROVED', decisionName: 'Approved', childId: 'line' };
  const tags = ['lineOfBusiness:Services'];
  const receipt = await ws.createCase(movement, tags);
  expect(receipt).toMatchObject({ sourceEventId: 'generated', caseId: 'platform' });
  await ws.reportMovement({ ...movement, eventCorrelationId: '' }, []);
  await ws.reportAssignment(assignment, tags);
  await ws.reportDecision({ ...decision, eventCorrelationId: '' });
  await ws.reportDecision({ ...decision, eventCorrelationId: ' event-1 ' }, tags);
  await ws.reportAssignment({ ...assignment, eventCorrelationId: ' ' });

  const calls = fetchImpl.mock.calls;
  expect(calls.map(([url]) => new URL(String(url)).pathname)).toEqual(
    ['movements', 'movements', 'assignments', 'decisions', 'decisions', 'assignments']
      .map((resource) => `/client-api/v2/workstreams/scope/${resource}`),
  );
  expect(calls.map(([, init]) => [init?.method, JSON.parse(init?.body as string)])).toEqual([
    ['POST', { ...movement, tags }],
    ['POST', movement],
    ['POST', { ...assignment, tags }],
    ['POST', decision],
    ['POST', { ...decision, eventCorrelationId: ' event-1 ', tags }],
    ['POST', { ...assignment, eventCorrelationId: ' ' }],
  ]);
  await client.close();
});

test('reads resources, recent and exact Cases, history and System state mappings', async () => {
  const known = { id: 'case+9 /#', queueResourceId: 'queue', assigneeResourceId: null, lastActivityAt: '2026-12-01T14:09:00Z' };
  const unknown = { id: 'older', lastActivityAt: '2026-12-01T13:00:00Z' };
  const detail = { caseId: known.id, stateHistory: [
    { eventId: 'assignment', type: 'assignment', timestamp: unknown.lastActivityAt, activeTimeSeconds: 0 },
    { eventId: 'decision', type: 'decision', timestamp: known.lastActivityAt, decisionMetadata: { childId: 'line-1', decisionCode: 'APPROVED' } }
  ] };
  const states = [
    { id: 'state-1', sourceName: 'Review', displayName: 'Review' },
    { id: 'state-2', sourceName: 'Done', displayName: 'Done' }
  ];
  const systemMapping = ['state-2', 'stale', 'state-1'];
  const resources = [{ resourceId: 'queue', externalId: 'q-12', externalSource: 'UM' }];
  const configuration = {
    workstreamId: 'scope', name: 'Request review', resources,
    capabilities: { movements: true, assignments: true, decisions: true, risks: false, slaTracking: true },
    states, movementReasons: [], decisionTypes: [], decisionReasons: [],
    systems: [
      { id: 'system', sourceName: 'UM', displayName: 'UM', stateIds: systemMapping },
      { id: 'omitted', sourceName: 'Old', displayName: 'Old' },
      { id: 'empty', sourceName: 'Empty', displayName: 'Empty', stateIds: [] }
    ]
  };
  const caseMissing = () => Response.json({ code: 'NOT_FOUND', message: 'Case not found' }, { status: 404 });
  const fetchImpl = vi.fn()
    .mockResolvedValueOnce(Response.json(configuration))
    .mockResolvedValueOnce(Response.json({ resources }))
    .mockResolvedValueOnce(Response.json({ cases: [known, unknown] }))
    .mockResolvedValueOnce(Response.json(known))
    .mockResolvedValueOnce(Response.json(known))
    .mockResolvedValueOnce(Response.json({ case: detail }))
    .mockResolvedValueOnce(caseMissing())
    .mockResolvedValueOnce(caseMissing())
    .mockResolvedValueOnce(caseMissing())
    .mockResolvedValueOnce(Response.json({ code: 'NOT_FOUND', message: 'Workstream not found' }, { status: 404 }));
  const client = new OperonClient({
    baseUrl: 'https://example.test/client-api',
    tokenProvider: { token: async () => ({ accessToken: 'bearer', workstreamId: 'scope' }) },
    fetchImpl
  });
  const ws = client.workstream();
  const config = await ws.getConfiguration();
  expect(config).toEqual(configuration);
  expect(statesForSystem(config, 'system')).toEqual([states[1], states[0]]);
  expect(config.systems?.[0].stateIds).toEqual(systemMapping);
  for (const id of ['omitted', 'empty', 'SYSTEM', 'UM']) expect(statesForSystem(config, id)).toEqual([]);
  expect(await ws.listResources()).toEqual(resources);
  const cases = await ws.listCases();
  expect(cases).toEqual([known, unknown]);
  expect(cases[0].assigneeResourceId).toBeNull();
  expect(cases[1]).not.toHaveProperty('assigneeResourceId');
  expect(await ws.getCase(known.id)).toEqual(known);
  expect(await ws.lookupCaseByCorrelationId(' source+case /# ')).toEqual(known);
  expect(await ws.getCaseHistory(known.id)).toEqual(detail);
  await expect(ws.getCase('missing')).rejects.toMatchObject({ status: 404, code: 'NOT_FOUND' });
  await expect(ws.lookupCaseByCorrelationId('missing')).rejects.toMatchObject({ status: 404 });
  expect(await client.getObservationCase('missing', ' legacy ')).toBeUndefined();
  await expect(client.getObservationCase('missing', 'missing-workstream')).rejects.toMatchObject({
    status: 404, message: 'Workstream not found',
  });
  await expect(ws.getCase('..')).rejects.toBeInstanceOf(ValidationError);
  await expect(ws.getCaseHistory(' ')).rejects.toBeInstanceOf(ValidationError);
  const base = '/client-api/v2/workstreams/scope/';
  expect(fetchImpl.mock.calls.map(([url]) => url.replace('https://example.test', ''))).toEqual([
    base + 'configuration',
    base + 'resources',
    base + 'cases',
    base + 'cases/case%2B9%20%2F%23',
    base + 'cases/lookup',
    base + 'cases/case%2B9%20%2F%23/history',
    base + 'cases/missing',
    base + 'cases/lookup',
    '/client-api/v2/workstreams/legacy/cases/missing',
    '/client-api/v2/workstreams/missing-workstream/cases/missing',
  ]);
  expect(fetchImpl.mock.calls[4][1].method).toBe('POST');
  expect(JSON.parse(fetchImpl.mock.calls[4][1].body)).toEqual({ correlationId: ' source+case /# ' });
  await client.close();
});

test('preserves Participant state IDs in Workstream, cached and PAT lists', async () => {
  const participants = [
    { id: 'p', did: 'did:example:p', stateIds: ['id-2', 'id-1'] },
    { id: 'old', did: 'did:example:old' },
    { id: 'empty', did: 'did:example:empty', stateIds: [] }
  ];
  const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
    const path = new URL(String(input)).pathname;
    if (path.endsWith('/workstreams/scope/participants')) return Response.json({ participants });
    if (path.endsWith('/interactions')) return Response.json({ data: [] });
    if (path.endsWith('/v1/participants')) return Response.json({ data: participants });
    throw new Error(`Unexpected path ${path}`);
  });
  const client = new OperonClient({
    tokenProvider: { token: async () => ({ accessToken: 'bearer', workstreamId: 'scope' }) }, fetchImpl
  });
  const workstream = await client.getWorkstreamParticipants();
  const cached = await client.participants();
  const pat = await fetchWorkstreamParticipants({ fetchImpl }, 'pat-token', 'scope');
  for (const list of [workstream.participants, cached, pat.participants]) {
    expect(list.map(item => item.stateIds)).toEqual([['id-2', 'id-1'], undefined, []]);
  }
  await client.close();
});
