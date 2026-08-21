from operon_sdk.models import WorkstreamInteraction, WorkstreamInteractionsResponse


def test_workstream_interactions_decode_source_code_and_find_first_normalized_match() -> None:
    response = WorkstreamInteractionsResponse.model_validate(
        {
            "interactions": [
                {"id": "missing", "workstreamId": "workstream-1", "status": "active"},
                {
                    "id": "active",
                    "workstreamId": "workstream-1",
                    "status": "active",
                    "sourceCode": "CLAIM-REVIEW",
                },
                {
                    "id": "inactive-first",
                    "workstreamId": "workstream-1",
                    "status": "inactive",
                    "sourceCode": "DUPLICATE",
                },
                {
                    "id": "archived-duplicate",
                    "workstreamId": "workstream-1",
                    "status": "archived",
                    "sourceCode": "duplicate",
                },
                {
                    "id": "archived-distinct",
                    "workstreamId": "workstream-1",
                    "status": "archived",
                    "sourceCode": "ARCHIVED-DISTINCT",
                },
                {
                    "id": "status-missing",
                    "workstreamId": "workstream-1",
                    "sourceCode": "NO-STATUS",
                },
                {
                    "id": "future-status",
                    "workstreamId": "workstream-1",
                    "status": "future-status",
                    "sourceCode": "FUTURE-STATUS",
                },
                {
                    "id": "whitespace",
                    "workstreamId": "workstream-1",
                    "status": "active",
                    "sourceCode": "  SPACE-CODE  ",
                },
                {
                    "id": "empty",
                    "workstreamId": "workstream-1",
                    "status": "active",
                    "sourceCode": "",
                },
            ]
        }
    )

    assert response.interactions[0].source_code == ""
    assert response.interactions[1].source_code == "CLAIM-REVIEW"
    assert response.interactions[7].source_code == "  SPACE-CODE  "
    before = response.model_dump()
    for source_code, interaction_id in [
        (" claim-review ", "active"),
        ("DUPLICATE", "inactive-first"),
        ("archived-distinct", "archived-distinct"),
        ("no-status", "status-missing"),
        ("future-status", "future-status"),
        (" space-code ", "whitespace"),
    ]:
        interaction = response.find_interaction_by_source_code(source_code)
        assert interaction is not None
        assert interaction.id == interaction_id
        if source_code == "DUPLICATE":
            assert interaction is response.interactions[2]
    assert response.model_dump() == before


def test_workstream_interaction_source_code_lookup_rejects_blank_and_does_not_mutate() -> None:
    response = WorkstreamInteractionsResponse(
        interactions=[
            WorkstreamInteraction(
                id="blank-configured",
                workstreamId="workstream-1",
                sourceCode="   ",
            ),
            WorkstreamInteraction(
                id="empty-configured",
                workstreamId="workstream-1",
                sourceCode="",
            ),
        ]
    )
    before = response.model_dump()

    assert WorkstreamInteractionsResponse().find_interaction_by_source_code("anything") is None
    assert response.find_interaction_by_source_code("") is None
    assert response.find_interaction_by_source_code("   ") is None
    assert response.find_interaction_by_source_code("unknown") is None
    assert response.model_dump() == before
