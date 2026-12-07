using Operon.Sdk.Errors;
using Operon.Sdk.Models;

namespace Operon.Sdk;

/// <summary>Reports and reads workflow events using the credential's Workstream scope.</summary>
public sealed class WorkstreamClient
{
    private readonly OperonClient _client;
    private readonly string? _workstreamId;

    internal WorkstreamClient(OperonClient client, string? workstreamId = null)
    {
        _client = client;
        _workstreamId = workstreamId;
    }

    /// <summary>Reports the opening movement and optional tags for a Case.</summary>
    public Task<ObservationReceipt> CreateCaseAsync(
        Movement opening, IEnumerable<string>? tags = null, CancellationToken cancellationToken = default)
        => ReportMovementAsync(opening, tags, cancellationToken);

    /// <summary>Reports a movement into a State, with optional name:value Case tags.</summary>
    public Task<ObservationReceipt> ReportMovementAsync(
        Movement movement, IEnumerable<string>? tags = null, CancellationToken cancellationToken = default)
        => ReportAsync("movements", movement, tags, cancellationToken);

    /// <summary>Reports queue or assignee changes, with optional name:value Case tags.</summary>
    public Task<ObservationReceipt> ReportAssignmentAsync(
        Assignment assignment, IEnumerable<string>? tags = null, CancellationToken cancellationToken = default)
        => ReportAsync("assignments", assignment, tags, cancellationToken);

    /// <summary>Reports a case or item decision, with optional name:value Case tags.</summary>
    public Task<ObservationReceipt> ReportDecisionAsync(
        Decision decision, IEnumerable<string>? tags = null, CancellationToken cancellationToken = default)
        => ReportAsync("decisions", decision, tags, cancellationToken);

    /// <summary>Gets the current status of a workflow event while its receipt is available.</summary>
    public Task<ObservationReceipt> GetReceiptAsync(string receiptId, CancellationToken cancellationToken = default)
        => GetAsync<ObservationReceipt>($"receipts/{Uri.EscapeDataString(receiptId)}", cancellationToken);

    /// <summary>Gets this Workstream's name, capture settings and catalogs.</summary>
    public Task<WorkstreamConfiguration> GetConfigurationAsync(CancellationToken cancellationToken = default)
        => GetAsync<WorkstreamConfiguration>("configuration", cancellationToken);

    /// <summary>Lists the saved resources in this Workstream.</summary>
    public async Task<IReadOnlyList<ObservationResource>> ListResourcesAsync(CancellationToken cancellationToken = default)
        => (await GetAsync<ResourcesResponse>("resources", cancellationToken).ConfigureAwait(false)).Resources;

    /// <summary>Lists up to ten Cases, ordered by most recent activity.</summary>
    public async Task<IReadOnlyList<ObservationCaseSummary>> ListCasesAsync(CancellationToken cancellationToken = default)
        => (await GetAsync<CasesResponse>("cases", cancellationToken).ConfigureAwait(false)).Cases;

    /// <summary>Gets a Case summary by its platform Case ID.</summary>
    public Task<ObservationCaseSummary> GetCaseAsync(string caseId, CancellationToken cancellationToken = default)
        => GetAsync<ObservationCaseSummary>(CasePath(caseId), cancellationToken);

    /// <summary>Gets a Case summary by its exact source correlation ID.</summary>
    public Task<ObservationCaseSummary> LookupCaseByCorrelationIdAsync(
        string correlationId, CancellationToken cancellationToken = default)
        => _client.ObservationRequestAsync<ObservationCaseSummary>(
            HttpMethod.Post, "cases/lookup", new { CorrelationId = correlationId }, _workstreamId, cancellationToken);

    /// <summary>Gets a Case's details and full event history by its platform Case ID.</summary>
    public async Task<ObservationCaseDetail> GetCaseHistoryAsync(
        string caseId, CancellationToken cancellationToken = default)
        => (await GetAsync<CaseHistoryResponse>($"{CasePath(caseId)}/history", cancellationToken).ConfigureAwait(false)).Case;

    private Task<ObservationReceipt> ReportAsync(
        string resource, FlatObservationEvent report, IEnumerable<string>? tags, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(report);
        var tagValues = tags?.ToArray();
        return _client.ObservationRequestAsync<ObservationReceipt>(
            HttpMethod.Post, resource, report with { Tags = tagValues is { Length: > 0 } ? tagValues : null },
            _workstreamId, cancellationToken);
    }

    private Task<T> GetAsync<T>(string resource, CancellationToken cancellationToken) where T : class
        => _client.ObservationRequestAsync<T>(HttpMethod.Get, resource, null, _workstreamId, cancellationToken);

    private static string CasePath(string caseId)
    {
        if (string.IsNullOrWhiteSpace(caseId) || caseId is "." or "..")
        {
            throw new ValidationException("invalid platform Case ID");
        }
        return $"cases/{Uri.EscapeDataString(caseId)}";
    }

    private sealed record ResourcesResponse
    {
        public required ObservationResource[] Resources { get; init; }
    }

    private sealed record CasesResponse
    {
        public required ObservationCaseSummary[] Cases { get; init; }
    }

    private sealed record CaseHistoryResponse
    {
        public required ObservationCaseDetail Case { get; init; }
    }
}
