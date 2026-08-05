using System;
using System.Collections.Generic;
using System.Linq;

namespace Operon.Sdk.Models;

/// <summary>
/// Workstream configuration details.
/// </summary>
public sealed class Workstream
{
    public string Id { get; set; } = string.Empty;
    public DateTimeOffset? CreatedAt { get; set; }
    public DateTimeOffset? UpdatedAt { get; set; }
    public string? CreatedBy { get; set; }
    public string? UpdatedBy { get; set; }
    public int? Version { get; set; }
    public string? CustomerId { get; set; }
    public string? WorkspaceId { get; set; }
    public string? Name { get; set; }
    public string? Description { get; set; }
    public string? Mode { get; set; }
    public string? Type { get; set; }
    public string? Status { get; set; }
    public WorkstreamState[]? States { get; set; }
    public string? DefaultStateId { get; set; }
    public string[]? InteractionIds { get; set; }
    public string? HcsTestTopicId { get; set; }
    public string? HcsLiveTopicId { get; set; }

    public WorkstreamState? FindState(string? id) => Find(id, state => state.Id);

    public WorkstreamState? FindStateByName(string? name) => Find(name, state => state.Name);

    public WorkstreamState? FindStateBySourceCode(string? sourceCode)
        => Find(sourceCode, state => state.SourceCode);

    public WorkstreamState? DefaultState() => FindState(DefaultStateId);

    public IReadOnlyList<WorkstreamState> ActiveStates()
        => (States ?? Array.Empty<WorkstreamState>())
            .Where(state => string.Equals(
                state.Status?.Trim(),
                "active",
                StringComparison.OrdinalIgnoreCase))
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
}
