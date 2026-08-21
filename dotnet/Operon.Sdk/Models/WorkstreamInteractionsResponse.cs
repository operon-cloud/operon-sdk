using System;
using System.Linq;

namespace Operon.Sdk.Models;

/// <summary>
/// Workstream interactions response payload.
/// </summary>
public sealed class WorkstreamInteractionsResponse
{
    public WorkstreamInteraction[] Interactions { get; set; } = Array.Empty<WorkstreamInteraction>();
    public int TotalCount { get; set; }
    public int Page { get; set; }
    public int PageSize { get; set; }
    public bool HasMore { get; set; }

    public WorkstreamInteraction? FindInteractionBySourceCode(string? sourceCode)
    {
        var needle = sourceCode?.Trim();
        return string.IsNullOrEmpty(needle)
            ? null
            : (Interactions ?? Array.Empty<WorkstreamInteraction>())
                .FirstOrDefault(interaction => interaction is not null && string.Equals(
                    interaction.SourceCode?.Trim(),
                    needle,
                    StringComparison.OrdinalIgnoreCase));
    }

    internal void NormalizeAliases()
    {
        foreach (var item in Interactions ?? Array.Empty<WorkstreamInteraction>())
        {
            item?.NormalizeAliases();
        }
    }
}
