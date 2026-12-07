using System.Text.Json;
using System.Text.Json.Serialization;

namespace Operon.Sdk.Models;

/// <summary>Common fields for an observed event in a source Case history.</summary>
public abstract record FlatObservationEvent
{
    private readonly string? _eventCorrelationId;

    /// <summary>Stable source event ID. If omitted or empty, Operon generates one.</summary>
    public string? EventCorrelationId
    {
        get => _eventCorrelationId;
        init => _eventCorrelationId = string.IsNullOrEmpty(value) ? null : value;
    }

    /// <summary>Stable Case identifier shared by events from the source system.</summary>
    public required string CaseCorrelationId { get; init; }

    /// <summary>The original event timestamp with its time zone offset.</summary>
    public required DateTimeOffset OccurredAt { get; init; }

    /// <summary>Optional ID of the Resource that carried out the event.</summary>
    public string? ActorResourceId { get; init; }

    /// <summary>Actor identifier from the credential's source system.</summary>
    public string? ActorExternalId { get; init; }

    /// <summary>Optional source display name. Requires an actor Resource ID or external ID.</summary>
    public string? ActorName { get; init; }

    [JsonInclude]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    internal string[]? Tags { get; init; }

    /// <summary>Measured active work in seconds. Null omits the measurement. Zero records measured zero.</summary>
    public long? ActiveTimeSeconds { get; init; }
}

/// <summary>Records a destination identified by its State code or saved ID.</summary>
public record Movement : FlatObservationEvent
{
    public string? StateCode { get; init; }
    public string? StateId { get; init; }
    public string? StateName { get; init; }
    public string? SystemCode { get; init; }
    public string? SystemId { get; init; }
    public string? SystemName { get; init; }
    public string? ReasonCode { get; init; }
    public string? ReasonId { get; init; }
    public string? ReasonName { get; init; }
}

/// <summary>Changes the queue, assignee, or both. A null operation leaves that dimension unchanged.</summary>
public record Assignment : FlatObservationEvent
{
    public ObservationAssignmentOperation? QueueOperation { get; init; }

    /// <summary>The queue Resource ID for a set operation.</summary>
    public string? QueueResourceId { get; init; }

    /// <summary>The source queue ID for a set operation.</summary>
    public string? QueueExternalId { get; init; }

    /// <summary>Optional source display name for the queue being set.</summary>
    public string? QueueName { get; init; }

    public ObservationAssignmentOperation? AssigneeOperation { get; init; }

    /// <summary>The assignee Resource ID for a set operation.</summary>
    public string? AssigneeResourceId { get; init; }

    /// <summary>The source assignee ID for a set operation.</summary>
    public string? AssigneeExternalId { get; init; }

    /// <summary>Optional source display name for the assignee being set.</summary>
    public string? AssigneeName { get; init; }
}

/// <summary>A change to one dimension of Case ownership.</summary>
[JsonConverter(typeof(ObservationAssignmentOperationConverter))]
public enum ObservationAssignmentOperation
{
    /// <summary>Assigns the specified Resource.</summary>
    Set,

    /// <summary>Explicitly clears the current Resource. Omit its ID.</summary>
    Clear
}

internal sealed class ObservationAssignmentOperationConverter()
    : JsonStringEnumConverter<ObservationAssignmentOperation>(JsonNamingPolicy.CamelCase, allowIntegerValues: false)
{
}

/// <summary>Records a Decision identified by its source code or saved Decision type ID.</summary>
public record Decision : FlatObservationEvent
{
    public string? DecisionCode { get; init; }
    public string? DecisionTypeId { get; init; }
    public string? DecisionName { get; init; }
    public string? SystemCode { get; init; }
    public string? SystemId { get; init; }
    public string? SystemName { get; init; }
    public string? ReasonCode { get; init; }
    public string? ReasonId { get; init; }
    public string? ReasonName { get; init; }

    /// <summary>Source ID of an item within the Case. Omit for a Case-level Decision.</summary>
    public string? ChildId { get; init; }
}

/// <summary>Flat movement request for the compatibility submission helper.</summary>
public sealed record FlatMovementRequest : Movement;

/// <summary>Flat assignment request for the compatibility submission helper.</summary>
public sealed record FlatAssignmentRequest : Assignment;

/// <summary>Flat decision request for the compatibility submission helper.</summary>
public sealed record FlatDecisionRequest : Decision;
