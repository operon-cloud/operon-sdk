using System;
using Operon.Sdk.Models;
using Xunit;

namespace Operon.Sdk.Tests;

public sealed class WorkstreamTests
{
    [Fact]
    public void StateHelpersUseTrimmedCaseInsensitiveFirstMatchSemantics()
    {
        var workstream = CreateWorkstream();

        Assert.Same(workstream.States![0], workstream.FindState(" STATE-1 "));
        Assert.Same(workstream.States[0], workstream.FindStateByName(" review "));
        Assert.Same(workstream.States[0], workstream.FindStateBySourceCode(" CLINICAL "));
        Assert.Null(workstream.FindState(" "));
        Assert.Null(workstream.FindState("missing"));
        Assert.Null(workstream.FindStateByName(null));
        Assert.Null(workstream.FindStateBySourceCode("unknown"));
        Assert.Same(workstream.States[0], workstream.DefaultState());
    }

    [Fact]
    public void ActiveStatesPreserveOrderAndReturnDefensiveCopies()
    {
        var workstream = CreateWorkstream();

        var active = workstream.ActiveStates();

        Assert.Equal(new[] { "state-1", "state-2" }, new[] { active[0].Id, active[1].Id });
        Assert.Equal("clinical", active[0].SourceCode);
        Assert.True(active[0].SlaClockStart);
        Assert.True(active[1].SlaClockStop);

        active[0].Name = "Changed";
        var returnedArray = Assert.IsType<WorkstreamState[]>(active);
        returnedArray[1] = new WorkstreamState { Id = "replacement", Name = "Replacement" };

        Assert.Equal("Review", workstream.States![0].Name);
        Assert.Equal("Escalated", workstream.States[1].Name);
        Assert.Equal("state-2", workstream.States[1].Id);
    }

    [Fact]
    public void HelpersHandleMissingStateCatalogAndDefault()
    {
        var workstream = new Workstream { DefaultStateId = "state-1", States = null };

        Assert.Null(workstream.FindState("state-1"));
        Assert.Null(workstream.FindStateByName("Review"));
        Assert.Null(workstream.FindStateBySourceCode("clinical"));
        Assert.Null(workstream.DefaultState());
        Assert.Empty(workstream.ActiveStates());
    }

    [Fact]
    public void InteractionModelsExcludeNonContractRouteProperties()
    {
        var propertyNames = new[] { "FromStateId", "FromStateLabel", "ToStateId", "ToStateLabel" };
        var modelTypes = new[] { typeof(InteractionSummary), typeof(WorkstreamInteraction) };

        foreach (var modelType in modelTypes)
        {
            foreach (var propertyName in propertyNames)
            {
                Assert.Null(modelType.GetProperty(propertyName));
            }
        }
    }

    private static Workstream CreateWorkstream()
        => new()
        {
            DefaultStateId = " state-1 ",
            States = new[]
            {
                new WorkstreamState
                {
                    Id = "state-1",
                    Name = "Review",
                    Status = " active ",
                    SourceCode = "clinical",
                    SlaClockStart = true
                },
                new WorkstreamState
                {
                    Id = "state-2",
                    Name = "Escalated",
                    Status = "ACTIVE",
                    SourceCode = " Clinical ",
                    SlaClockStop = true
                },
                new WorkstreamState
                {
                    Id = "state-3",
                    Name = "Closed",
                    Status = "inactive",
                    SourceCode = "closed"
                }
            }
        };
}
