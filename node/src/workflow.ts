import { ValidationError } from './errors.js';
import type {
  Assignment,
  AssignmentRequest,
  Decision,
  DecisionRequest,
  Movement,
  MovementRequest,
  ObservationCaseDetail,
  ObservationCaseSummary,
  ObservationResource,
  Receipt,
  WorkstreamConfiguration,
} from './observations.js';

interface RequestOptions {
  signal?: AbortSignal;
}

export type WorkflowRequestBody =
  | MovementRequest
  | AssignmentRequest
  | DecisionRequest
  | ((Movement | Assignment | Decision) & { tags?: readonly string[] })
  | { correlationId: string };

type WorkflowRequest = <T>(
  method: 'GET' | 'POST',
  resource: string,
  signal?: AbortSignal,
  body?: WorkflowRequestBody,
) => Promise<T>;

/** Reports and reads case activity using the Workstream scoped to the client credential. */
export class WorkstreamClient {
  constructor(private readonly request: WorkflowRequest) {}

  /** Reports the opening movement. Publication creates the case and adds its tags. */
  async createCase(
    opening: Movement, tags?: readonly string[], options?: RequestOptions,
  ): Promise<Receipt> {
    return this.reportMovement(opening, tags, options);
  }

  async reportMovement(
    movement: Movement, tags?: readonly string[], { signal }: RequestOptions = {},
  ): Promise<Receipt> {
    return this.request('POST', 'movements', signal, { ...movement, tags: tags?.length ? tags : undefined });
  }

  async reportAssignment(
    assignment: Assignment, tags?: readonly string[], { signal }: RequestOptions = {},
  ): Promise<Receipt> {
    return this.request('POST', 'assignments', signal, { ...assignment, tags: tags?.length ? tags : undefined });
  }

  async reportDecision(
    decision: Decision, tags?: readonly string[], { signal }: RequestOptions = {},
  ): Promise<Receipt> {
    return this.request('POST', 'decisions', signal, { ...decision, tags: tags?.length ? tags : undefined });
  }

  async getReceipt(receiptId: string, { signal }: RequestOptions = {}): Promise<Receipt> {
    return this.request('GET', `receipts/${encodeURIComponent(receiptId)}`, signal);
  }

  async getConfiguration({ signal }: RequestOptions = {}): Promise<WorkstreamConfiguration> {
    return this.request('GET', 'configuration', signal);
  }

  async listResources({ signal }: RequestOptions = {}): Promise<ObservationResource[]> {
    const response = await this.request<{ resources: ObservationResource[] }>('GET', 'resources', signal);
    return response.resources;
  }

  /** Lists up to ten cases in order of most recent activity. */
  async listCases({ signal }: RequestOptions = {}): Promise<ObservationCaseSummary[]> {
    const response = await this.request<{ cases: ObservationCaseSummary[] }>('GET', 'cases', signal);
    return response.cases;
  }

  /** Looks up an exact platform case ID. An absent case raises an API error with status 404. */
  async getCase(caseId: string, { signal }: RequestOptions = {}): Promise<ObservationCaseSummary> {
    return this.request('GET', casePath(caseId), signal);
  }

  /** Looks up an exact source correlation ID. An absent case raises an API error with status 404. */
  async lookupCaseByCorrelationId(
    correlationId: string, { signal }: RequestOptions = {},
  ): Promise<ObservationCaseSummary> {
    return this.request('POST', 'cases/lookup', signal, { correlationId });
  }

  async getCaseHistory(caseId: string, { signal }: RequestOptions = {}): Promise<ObservationCaseDetail> {
    const response = await this.request<{ case: ObservationCaseDetail }>(
      'GET', `${casePath(caseId)}/history`, signal,
    );
    return response.case;
  }
}

function casePath(caseId: string): string {
  if (!caseId.trim() || caseId === '.' || caseId === '..') {
    throw new ValidationError('invalid platform Case ID');
  }
  return `cases/${encodeURIComponent(caseId)}`;
}
