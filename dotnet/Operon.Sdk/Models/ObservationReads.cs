using System.Text.Json;
using System.Text.Json.Serialization;

namespace Operon.Sdk.Models;

/// <summary>A saved Workstream Resource usable in a flat Observation request.</summary>
public sealed record ObservationResource
{
    public required string ResourceId { get; init; }
    public required string ExternalId { get; init; }
    public string? ExternalSource { get; init; }
    public string? DisplayName { get; init; }
}

/// <summary>The latest observed State, System, and ownership of a Case.</summary>
public sealed record ObservationCaseSummary
{
    public required string Id { get; init; }
    public string? CorrelationId { get; init; }
    public string? State { get; init; }
    public string? LastKnownStateId { get; init; }
    public string? LastKnownStateCode { get; init; }
    public string? LastKnownStateLabel { get; init; }
    public string? SystemId { get; init; }
    public string? SystemCode { get; init; }
    public string? SystemName { get; init; }

    /// <summary>Last known queue Resource ID or explicit clear, when present.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ObservationCaseResourceId QueueResourceId { get; init; }

    /// <summary>Last known assignee Resource ID or explicit clear, when present.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ObservationCaseResourceId AssigneeResourceId { get; init; }

    public required DateTimeOffset LastActivityAt { get; init; }
}

/// <summary>Distinguishes an omitted Resource ID, an explicit clear, and a known ID.</summary>
[JsonConverter(typeof(ObservationCaseResourceIdConverter))]
public readonly record struct ObservationCaseResourceId
{
    /// <summary>Creates a present field. A null value represents an explicit clear.</summary>
    public ObservationCaseResourceId(string? value)
    {
        IsPresent = true;
        Value = value;
    }

    /// <summary>Whether the response supplied a string or an explicit null.</summary>
    public bool IsPresent { get; }

    /// <summary>The Resource ID, if known. Use <see cref="IsPresent"/> to distinguish a clear from omission.</summary>
    public string? Value { get; }
}

internal sealed class ObservationCaseResourceIdConverter : JsonConverter<ObservationCaseResourceId>
{
    public override ObservationCaseResourceId Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return new ObservationCaseResourceId(reader.GetString());
    }

    public override void Write(Utf8JsonWriter writer, ObservationCaseResourceId value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.Value);
    }
}

/// <summary>The public detail of a Case and its events in chronological order.</summary>
public sealed record ObservationCaseDetail
{
    public required string CaseId { get; init; }
    public string? CorrelationId { get; init; }
    public string? ExternalRef { get; init; }
    public required string CurrentState { get; init; }
    public ObservationCaseStateSource? CurrentStateSource { get; init; }
    public DateTimeOffset? CurrentStateSince { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public required DateTimeOffset LastTouchAt { get; init; }
    public required ObservationHistoryEvent[] StateHistory { get; init; }
}

/// <summary>The configured State and its original source vocabulary.</summary>
public sealed record ObservationCaseStateSource
{
    public string? Id { get; init; }
    public string? SourceCode { get; init; }
    public string? SourceName { get; init; }
}

/// <summary>The public projection of an event in the Case history.</summary>
public sealed record ObservationHistoryEvent
{
    public required string EventId { get; init; }
    public required DateTimeOffset Timestamp { get; init; }

    /// <summary>Event family, such as movement, assignment, or decision.</summary>
    public required string Type { get; init; }

    public string? TimelineKind { get; init; }
    public string? Description { get; init; }
    public string? State { get; init; }
    public string? StateKey { get; init; }
    public string? PreviousState { get; init; }
    public string? FromStateId { get; init; }
    public string? ToStateId { get; init; }
    public string? MovementDirection { get; init; }
    public string? AssignmentOperation { get; init; }
    public string? Actor { get; init; }
    public string? ActorType { get; init; }
    public string? ActorCategory { get; init; }
    public string? ActorExternalId { get; init; }
    public string? ActorExternalDisplayName { get; init; }
    public string? ActorExternalSource { get; init; }
    public string? AssigneeExternalId { get; init; }
    public string? AssigneeExternalDisplayName { get; init; }
    public string? AssigneeExternalSource { get; init; }
    public string? DecisionType { get; init; }
    public ObservationDecisionMetadata? DecisionMetadata { get; init; }

    /// <summary>Measured active work on this event, if supplied.</summary>
    public long? ActiveTimeSeconds { get; init; }

    public string? ActiveTimeSource { get; init; }

    /// <summary>Elapsed minutes since the preceding event, when available.</summary>
    public double? DurationMinutes { get; init; }
}

/// <summary>Source evidence and context for a Decision in Case history.</summary>
public sealed record ObservationDecisionMetadata
{
    public string? Kind { get; init; }
    public string? DecisionTypeId { get; init; }
    public string? DecisionReasonId { get; init; }
    public string? DecisionCode { get; init; }
    public string? DecisionName { get; init; }
    public string? DecisionReasonCode { get; init; }
    public string? DecisionReasonName { get; init; }
    public string? PreviousDecisionCode { get; init; }
    public string? PreviousDecisionName { get; init; }
    public string? PreviousDecisionReasonCode { get; init; }
    public string? PreviousDecisionReasonName { get; init; }
    public string? StateId { get; init; }
    public string? StateCode { get; init; }
    public string? StateName { get; init; }

    /// <summary>Source ID of the item within the Case, when supplied.</summary>
    public string? ChildId { get; init; }

    public string? SourceSystem { get; init; }
    public string? EventCorrelationId { get; init; }
    public string? SourceEventId { get; init; }
    public string? SourceReference { get; init; }
}
