# Operon Rust SDK

Use the Rust SDK to report when a request changes state, changes ownership,
or receives a decision. Operon groups those events into a Case using the ID
your application already has.

## Installation

Download `operon-sdk-2.0.0.crate` from the
[v2.0.0 release](https://github.com/operon-cloud/operon-sdk/releases/tag/v2.0.0).
Extract it beside your application with `tar xf operon-sdk-2.0.0.crate`,
then use the extracted directory as a Cargo path dependency.

```toml
[dependencies]
operon-sdk = { path = "../operon-sdk-2.0.0" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Report case activity

In Console, create a Workstream M2M client for an active Observation Workstream.
Enable **Observations** under **Allowed APIs**, associate your integration's
source DID, and enable capture for the event types you plan to report. Set
`OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET` in your application's environment.
Reuse one `OperonClient` and access the credential's Workstream through
`client.workstream()`.

The examples follow selected rows for `REQ-001` from the
[customer workbook](https://github.com/operon-cloud/operon-sdk/blob/main/examples/request-review-four-tabs.xlsx). They use
fictional names and adapt the workbook's self-assignment into a handoff
between two people.

| Workbook tab | Rust call | What to carry over |
| --- | --- | --- |
| Cases | `create_case` | Join `case_id` and `tags` to the first Movement for that case. |
| Movements | `create_case` for the opening row, then `report_movement` | Destination state and optional movement reason, each with its code and name. |
| Assignments | `report_assignment` | Queue and assignee operations, with destination IDs and names for each set. |
| Decisions | `report_decision` | Decision code and name, plus reason code and name when supplied. |

A movement needs a state code or saved state ID. An assignment needs at
least one queue or assignee operation. A decision needs a decision code
or saved decision type ID.

Every report requires your application's case ID (`case_correlation_id`) and
event timestamp (`occurred_at`). These correspond to `case_id` and `timestamp`
on the three event tabs. Map `event_id` to `event_correlation_id` when available.
If you leave it as `None` or pass an empty string, Operon generates an ID and
returns it in `receipt.source_event_id`. Repeating a report without an event ID
generates another ID, even for the same case and timestamp.
Map `actor_id` and `actor_name` to `actor_external_id` and `actor_name`. Use
`None` for a blank `active_time_seconds` cell and `Some(0)` for a measured zero.

### Open a case

In the workbook, Maya Patel opens `REQ-001` in Draft. Send the opening
Movement `REQ-001-0001` with the two Case tags. You can report new actor IDs
on the first event. The optional name records the source display name at that
time.

```rust,no_run
use std::error::Error;

use operon_sdk::models::{Movement, WorkflowEvent};
use operon_sdk::{OperonClient, OperonConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = OperonConfig::builder()
        .client_id(std::env::var("OPERON_CLIENT_ID")?)
        .client_secret(std::env::var("OPERON_CLIENT_SECRET")?)
        .build()?;
    let client = OperonClient::new(config)?;
    let workstream = client.workstream();

    let opening = workstream.create_case(
        &Movement {
            event: WorkflowEvent {
                event_correlation_id: Some("REQ-001-0001".into()),
                case_correlation_id: "REQ-001".into(),
                occurred_at: "2026-11-25T21:14:27.815824798Z".parse()?,
                actor_external_id: Some("sandbox-requester".into()),
                actor_name: Some("Maya Patel".into()),
                ..Default::default()
            },
            state_code: Some("DRAFT".into()),
            state_name: Some("Draft".into()),
            ..Default::default()
        },
        &["lineOfBusiness:Services", "customerCategory:Enterprise"],
    ).await?;

    println!("{}", opening.receipt_id);
    client.close().await;
    Ok(())
}
```

Publication creates the Case for a new source case ID. For an existing Case,
it adds the Movement to that Case. Tags are `name:value` strings and merge
into the Case. Matching ignores letter case across the full pair, so
different values can share a name. An empty tag slice preserves existing tags.

### Report case activities as observations

Add these examples to `main` before `client.close().await`. A movement records
which state the case entered. An assignment records a change to its queue or
assignee. A decision records an outcome for the case or an item within it.

#### Movement

Maya Patel moves the request into review. The workbook provides
`REQ-001-0005` for this movement. The example leaves it out to show how
Operon generates an event ID.

```rust
let movement = workstream.report_movement(
    &Movement {
        event: WorkflowEvent {
            case_correlation_id: "REQ-001".into(),
            occurred_at: "2026-11-27T13:53:17.352552827Z".parse()?,
            actor_external_id: Some("sandbox-requester".into()),
            actor_name: Some("Maya Patel".into()),
            ..Default::default()
        },
        state_code: Some("IN_REVIEW".into()),
        state_name: Some("In Review".into()),
        ..Default::default()
    },
    &[],
).await?;

println!("{}", movement.source_event_id);
```

#### Assignment

Daniel Brooks assigns the case to Elena Ruiz. Daniel is the actor because he
makes the change. Elena is the assignee because she receives the work.
The queue stays the same.

```rust
use operon_sdk::models::{Assignment, AssignmentOperation};

workstream.report_assignment(
    &Assignment {
        event: WorkflowEvent {
            event_correlation_id: Some("REQ-001-0006".into()),
            case_correlation_id: "REQ-001".into(),
            occurred_at: "2026-11-27T13:53:17.352552827Z".parse()?,
            actor_external_id: Some("review-coordinator-17".into()),
            actor_name: Some("Daniel Brooks".into()),
            ..Default::default()
        },
        assignee_operation: Some(AssignmentOperation::Set),
        assignee_external_id: Some("sandbox-reviewer".into()),
        assignee_name: Some("Elena Ruiz".into()),
        ..Default::default()
    },
    &[],
).await?;
```

For a queue set, supply `queue_operation: Some(AssignmentOperation::Set)`,
the queue's `queue_external_id`, and its optional `queue_name`. For a clear,
use `AssignmentOperation::Clear` and leave both IDs and the name unset for the
role. Omitting an operation keeps the current value. You can use a new name
for the same ID in a later report. Earlier events keep the name recorded at
the time.

#### Decision

Elena Ruiz approves the request. The workbook has blank reason fields for
this decision.

```rust
use operon_sdk::models::Decision;

let decision = Decision {
    event: WorkflowEvent {
        event_correlation_id: Some("REQ-001-0007".into()),
        case_correlation_id: "REQ-001".into(),
        occurred_at: "2026-11-28T05:38:11.074589644Z".parse()?,
        actor_external_id: Some("sandbox-reviewer".into()),
        actor_name: Some("Elena Ruiz".into()),
        ..Default::default()
    },
    decision_code: Some("APPROVED".into()),
    decision_name: Some("Approved".into()),
    ..Default::default()
};

workstream.report_decision(&decision, &[]).await?;
```

### Add case tags later

If a later event establishes a tag, include it when you report that event.
For example, if the decision identifies an expedited request, use
`workstream.report_decision(&decision, &["priority:expedited"]).await?`
as its submission call. Movement and assignment reports accept the same
tag argument.

### Read configuration, receipts, and cases

Call `get_configuration()` for the Workstream's name, capture settings,
states, systems, movement reasons, decision types, decision reasons, and
resources. Use source codes or saved catalog IDs. Call
`configuration.states_for_system(system_id)` for a system's mapped states.
Use `actor_resource_id`, `queue_resource_id`, or `assignee_resource_id` to
select a saved Operon resource from `configuration.resources` or
`list_resources()`. Choose one ID per role. The optional display name works
with either ID.

A receipt acknowledges that Operon queued the event for publication.
Call `get_receipt(&receipt.receipt_id)` while the receipt is available to
check its status. Failed receipts include a failure code.
`receipt.case_id` carries the platform Case ID when available, and
`receipt.case_correlation_id` carries the source case ID. The receipt can
expire after publication.

Use `lookup_case_by_correlation_id("REQ-001")` to find the published Case by
your source ID, or `get_case(case_id)` when you have the platform ID.
`list_cases()` returns up to ten Cases ordered by latest activity.
Pass the platform ID to `get_case_history(case_id)` to read the full event
history.

The history call returns `CASE_HISTORY_TOO_LARGE` if the history exceeds
the response limit.

## Authentication and lifecycle

The SDK exchanges server-side client credentials for short-lived access tokens
and manages renewal. Store credentials in a server-side secret manager.
See [Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect)
for scoped credential setup.

Create one `OperonClient` per credential configuration. Call `init().await`
at startup to surface authentication errors early, or let the first report
initialize the client. Call `close().await` when the application shuts down.

## Development and packaging

From the crate directory, `rust/operon-sdk/`:

```bash
cargo test --locked
cargo clippy --locked -- -D warnings
cargo package --locked
```

Licensed under MIT.
