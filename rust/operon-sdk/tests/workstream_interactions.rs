use operon_sdk::models::WorkstreamInteractionsResponse;

#[test]
fn interaction_source_code_decodes_and_finds_first_normalized_match_without_mutation() {
    let response: WorkstreamInteractionsResponse = serde_json::from_value(serde_json::json!({
        "interactions": [
            { "id": "missing", "status": "active" },
            { "id": "active-first", "status": "active", "sourceCode": "  Review-Code  " },
            { "id": "inactive", "status": "inactive", "sourceCode": "INACTIVE-CODE" },
            { "id": "archived-duplicate", "status": "archived", "sourceCode": "REVIEW-CODE" },
            { "id": "archived-distinct", "status": "archived", "sourceCode": "ARCHIVED-CODE" },
            { "id": "status-missing", "sourceCode": "STATUSLESS-CODE" },
            { "id": "future", "status": "future", "sourceCode": "FUTURE-CODE" },
            { "id": "empty", "status": "active", "sourceCode": "" },
            { "id": "whitespace", "status": "inactive", "sourceCode": "   " }
        ]
    }))
    .unwrap();

    assert_eq!(response.interactions[0].source_code, None);
    assert_eq!(
        response.interactions[1].source_code.as_deref(),
        Some("  Review-Code  ")
    );
    assert_eq!(response.interactions[2].status.as_deref(), Some("inactive"));
    assert_eq!(response.interactions[3].status.as_deref(), Some("archived"));
    assert_eq!(response.interactions[4].status.as_deref(), Some("archived"));
    assert_eq!(response.interactions[5].status, None);
    assert_eq!(response.interactions[6].status.as_deref(), Some("future"));
    let original = serde_json::to_value(&response).unwrap();

    let first = response
        .find_interaction_by_source_code(" review-code ")
        .unwrap();
    assert_eq!(first.id, "active-first");
    assert!(std::ptr::eq(first, &response.interactions[1]));
    assert_eq!(
        response
            .find_interaction_by_source_code("REVIEW-CODE")
            .unwrap()
            .id,
        "active-first"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code(" archived-code ")
            .unwrap()
            .id,
        "archived-distinct"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code(" inactive-code ")
            .unwrap()
            .id,
        "inactive"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code("statusless-code")
            .unwrap()
            .id,
        "status-missing"
    );
    assert_eq!(
        response
            .find_interaction_by_source_code("future-code")
            .unwrap()
            .id,
        "future"
    );
    assert!(response.find_interaction_by_source_code("").is_none());
    assert!(response.find_interaction_by_source_code("   ").is_none());
    assert!(response
        .find_interaction_by_source_code("missing")
        .is_none());
    assert!(response.find_interaction_by_source_code("empty").is_none());
    assert!(response
        .find_interaction_by_source_code("whitespace")
        .is_none());

    assert_eq!(serde_json::to_value(&response).unwrap(), original);
    assert_eq!(
        serde_json::to_value(&response.interactions[1]).unwrap()["sourceCode"],
        "  Review-Code  "
    );
}

#[test]
fn interaction_source_code_lookup_returns_none_for_an_empty_response() {
    let response: WorkstreamInteractionsResponse =
        serde_json::from_value(serde_json::json!({})).unwrap();

    assert!(response.interactions.is_empty());
    assert!(response
        .find_interaction_by_source_code("review-code")
        .is_none());
}
