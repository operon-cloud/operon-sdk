namespace Operon.Sdk.Models;

public sealed record ObservationSourceValue
{
    public string? SourceCode { get; init; }
    public string? SourceName { get; init; }
}

public sealed record ObservationActor
{
    public required string ExternalId { get; init; }
    public string? DisplayName { get; init; }
}

public abstract record ObservationEvent
{
    public required string SourceEventId { get; init; }
    public required string CaseCorrelationId { get; init; }
    public required DateTimeOffset OccurredAt { get; init; }
    public long? SourceSequence { get; init; }
    public long? ActiveTimeSeconds { get; init; }
    public ObservationActor? Actor { get; init; }
}

public sealed record MovementRequest : ObservationEvent
{
    public required ObservationSourceValue State { get; init; }
    public ObservationSourceValue? PreviousState { get; init; }
    public ObservationSourceValue? Reason { get; init; }
}

public sealed record AssignmentRequest : ObservationEvent
{
    public required string Operation { get; init; }
    public ObservationActor? Assignee { get; init; }
}

public sealed record DecisionRequest : ObservationEvent
{
    public required ObservationSourceValue Decision { get; init; }
    public ObservationSourceValue? Reason { get; init; }
    public ObservationSourceValue? State { get; init; }
}

public sealed record ObservationReceipt
{
    public required string ReceiptId { get; init; }
    public required string SourceEventId { get; init; }
    public required string CaseCorrelationId { get; init; }
    public required string Status { get; init; }
    public required DateTimeOffset AcceptedAt { get; init; }
    public string? FailureCode { get; init; }

    /// <summary>The platform Case ID, when available.</summary>
    public string? CaseId { get; init; }
}

public sealed record ObservationCapabilities
{
    public required bool Movements { get; init; }
    public required bool Assignments { get; init; }
    public required bool Decisions { get; init; }
    public required bool Risks { get; init; }
    public required bool SlaTracking { get; init; }
}

/// <summary>A configured source vocabulary value and its display label.</summary>
public record ObservationCatalogEntry
{
    /// <summary>Platform ID for a saved catalog entry, when available.</summary>
    public string? Id { get; init; }

    public string? SourceCode { get; init; }
    public required string SourceName { get; init; }
    public required string DisplayName { get; init; }
    public string? SourceSystem { get; init; }
    public string? Status { get; init; }
}

/// <summary>A configured System and its optional mapping to States.</summary>
public sealed record ObservationSystemCatalogEntry : ObservationCatalogEntry
{
    /// <summary>IDs of States in the same configuration response.</summary>
    public string[]? StateIds { get; init; }
}

/// <summary>Capture settings and catalogs for a Workstream.</summary>
public record WorkstreamConfiguration
{
    public required string WorkstreamId { get; init; }
    /// <summary>The Workstream name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Saved resources that can be used when reporting workflow events.</summary>
    public ObservationResource[] Resources { get; init; } = [];
    public required ObservationCapabilities Capabilities { get; init; }
    public required ObservationCatalogEntry[] States { get; init; }
    public required ObservationCatalogEntry[] MovementReasons { get; init; }
    public required ObservationCatalogEntry[] DecisionTypes { get; init; }
    public required ObservationCatalogEntry[] DecisionReasons { get; init; }

    /// <summary>Configured Systems for the Workstream.</summary>
    public ObservationSystemCatalogEntry[] Systems { get; init; } = [];

    /// <summary>Resolves an exact System ID against this configuration, preserving mapping order and skipping unknown States.</summary>
    public IReadOnlyList<ObservationCatalogEntry> StatesForSystem(string systemId)
    {
        if (string.IsNullOrEmpty(systemId))
        {
            return [];
        }

        var system = Array.Find(Systems, item => item.Id == systemId);
        if (system?.StateIds is not { Length: > 0 } stateIds)
        {
            return [];
        }

        var statesById = new Dictionary<string, ObservationCatalogEntry>(StringComparer.Ordinal);
        foreach (var state in States)
        {
            if (!string.IsNullOrEmpty(state.Id))
            {
                statesById[state.Id] = state;
            }
        }

        var result = new List<ObservationCatalogEntry>(stateIds.Length);
        foreach (var id in stateIds)
        {
            if (statesById.TryGetValue(id, out var state))
            {
                result.Add(state);
            }
        }
        return result;
    }
}


/// <summary>Capture settings exposed by the compatibility configuration helper.</summary>
public sealed record ObservationConfiguration : WorkstreamConfiguration
{
    /// <summary>The operation mode of the Workstream.</summary>
    public string OperationMode { get; init; } = "observation";
}
