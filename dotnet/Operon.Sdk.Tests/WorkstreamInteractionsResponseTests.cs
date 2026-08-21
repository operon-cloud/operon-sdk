using System.Text.Json;
using Operon.Sdk.Models;
using Xunit;

namespace Operon.Sdk.Tests;

public sealed class WorkstreamInteractionsResponseTests
{
    [Fact]
    public void FindInteractionBySourceCode_DeserializesAndFindsFirstNormalizedMatchWithoutMutation()
    {
        const string fixture = """
            {
              "interactions": [
                { "id": "missing", "status": "missing" },
                { "id": "active", "status": "active", "sourceCode": "ACTIVE-REVIEW" },
                { "id": "inactive-first", "status": "inactive", "sourceCode": " review " },
                { "id": "archived-duplicate", "status": "archived", "sourceCode": "REVIEW" },
                { "id": "archived-distinct", "status": "archived", "sourceCode": "ARCHIVED" },
                { "id": "status-missing", "sourceCode": "NO-STATUS" },
                { "id": "future", "status": "future", "sourceCode": "FUTURE" },
                { "id": "empty", "status": "active", "sourceCode": "" },
                { "id": "whitespace", "status": "active", "sourceCode": "   " }
              ]
            }
            """;

        var response = JsonSerializer.Deserialize<WorkstreamInteractionsResponse>(
            fixture,
            new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        var interactions = response.Interactions;

        Assert.Null(interactions[0].SourceCode);
        Assert.Equal("ACTIVE-REVIEW", interactions[1].SourceCode);
        Assert.Equal(" review ", interactions[2].SourceCode);
        Assert.Equal("REVIEW", interactions[3].SourceCode);
        Assert.Equal("ARCHIVED", interactions[4].SourceCode);
        Assert.Equal("NO-STATUS", interactions[5].SourceCode);
        Assert.Equal("FUTURE", interactions[6].SourceCode);
        Assert.Equal(string.Empty, interactions[7].SourceCode);
        Assert.Equal("   ", interactions[8].SourceCode);
        Assert.Equal(
            new[] { "missing", "active", "inactive", "archived", "archived", null, "future", "active", "active" },
            Array.ConvertAll(interactions, interaction => interaction.Status));

        var review = response.FindInteractionBySourceCode(" REVIEW ");

        Assert.Same(interactions[2], review);
        Assert.Same(interactions[1], response.FindInteractionBySourceCode("active-review"));
        Assert.Same(interactions[4], response.FindInteractionBySourceCode(" archived "));
        Assert.Same(interactions[5], response.FindInteractionBySourceCode("no-status"));
        Assert.Same(interactions[6], response.FindInteractionBySourceCode("future"));
        Assert.Null(response.FindInteractionBySourceCode(null));
        Assert.Null(response.FindInteractionBySourceCode(string.Empty));
        Assert.Null(response.FindInteractionBySourceCode(" \t "));
        Assert.Null(response.FindInteractionBySourceCode("unknown"));
        Assert.Null(response.FindInteractionBySourceCode("missing"));
        Assert.Null(response.FindInteractionBySourceCode("empty"));
        Assert.Null(response.FindInteractionBySourceCode("whitespace"));
        Assert.Same(interactions[2], response.FindInteractionBySourceCode("review"));
        Assert.Equal(" review ", interactions[2].SourceCode);

        response.Interactions = Array.Empty<WorkstreamInteraction>();
        Assert.Null(response.FindInteractionBySourceCode("review"));

        response.Interactions = null!;
        Assert.Null(response.FindInteractionBySourceCode("review"));
    }
}
