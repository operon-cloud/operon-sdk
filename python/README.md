# Operon Python SDK

Use the asynchronous Python SDK to tell Operon what happens in your
application. When a request arrives, you can record when work starts, who
takes ownership, and what gets decided. Operon groups those events into a Case
using the ID your application already has. Requires Python 3.10 or newer.

## Installation

Download `operon_sdk-2.0.0-py3-none-any.whl` from the
[v2.0.0 release](https://github.com/operon-cloud/operon-sdk/releases/tag/v2.0.0).
Activate your application's virtual environment, then run this command in
the download directory.

```bash
python -m pip install ./operon_sdk-2.0.0-py3-none-any.whl
```

## Report case activity

In Console, create a Workstream M2M client for an active Observation Workstream.
Enable **Observations** under **Allowed APIs**, associate your integration's
source DID, and enable capture for the event types you plan to report. Set
`OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`. Reuse one `OperonClient`
across requests. `client.workstream()` uses the Workstream assigned to those
credentials.

The examples follow selected rows for `REQ-001` from the
[customer workbook](https://github.com/operon-cloud/operon-sdk/blob/main/examples/request-review-four-tabs.xlsx). They use
fictional names and adapt the workbook's self-assignment into a handoff
between two people.

| Workbook tab | SDK method | What to carry over |
| --- | --- | --- |
| Cases | `create_case` | Join `case_id` and `tags` to the first Movement. |
| Movements | `create_case` for the first Movement, then `report_movement` | Destination state and optional reason, each with its code and name. |
| Assignments | `report_assignment` | Queue and assignee operations, with the destination IDs and optional names for each set. |
| Decisions | `report_decision` | Decision code and name, plus a reason code and name when supplied. |

A movement needs a state code or saved state ID. An assignment needs at
least one queue or assignee operation. A decision needs a decision code
or saved decision type ID.

Every report uses your application's case ID (`case_correlation_id`) and a
timezone-aware event timestamp (`occurred_at`). Pass the source's
`event_id` as `event_correlation_id` when available. If you omit it, Operon
generates an ID and returns it in `receipt.source_event_id`. Sending again
without an event ID generates another ID. Use `actor_external_id` and
`actor_name` for `actor_id` and `actor_name`. Omit `active_time_seconds`
for a blank duration, and pass `0` for a measured zero.

```python
import asyncio
from datetime import datetime, timezone

from operon_sdk import Assignment, Decision, Movement, OperonClient, OperonConfig


async def main() -> None:
    async with OperonClient(OperonConfig.from_env()) as client:
        await client.init()
        ws = client.workstream()

        # Maya opens REQ-001 in Draft. Carry over its tags from the Cases tab.
        opening = await ws.create_case(
            Movement(
                event_correlation_id="REQ-001-0001",
                case_correlation_id="REQ-001",
                occurred_at=datetime(2026, 11, 25, 21, 14, 27, 815824, tzinfo=timezone.utc),
                actor_external_id="sandbox-requester",
                actor_name="Maya Patel",
                state_code="DRAFT",
                state_name="Draft",
            ),
            tags=["lineOfBusiness:Services", "customerCategory:Enterprise"],
        )
        print(opening.receipt_id)

        # Maya moves the request into review. Leave out its workbook event ID to show how Operon generates one.
        movement = await ws.report_movement(
            Movement(
                case_correlation_id="REQ-001",
                occurred_at=datetime(2026, 11, 27, 13, 53, 17, 352552, tzinfo=timezone.utc),
                actor_external_id="sandbox-requester",
                actor_name="Maya Patel",
                state_code="IN_REVIEW",
                state_name="In Review",
            )
        )
        print(movement.source_event_id)

        # Daniel is the actor. Elena receives the work and the queue stays the same.
        await ws.report_assignment(
            Assignment(
                event_correlation_id="REQ-001-0006",
                case_correlation_id="REQ-001",
                occurred_at=datetime(2026, 11, 27, 13, 53, 17, 352552, tzinfo=timezone.utc),
                actor_external_id="review-coordinator-17",
                actor_name="Daniel Brooks",
                assignee_operation="set",
                assignee_external_id="sandbox-reviewer",
                assignee_name="Elena Ruiz",
            )
        )

        await ws.report_decision(
            Decision(
                event_correlation_id="REQ-001-0007",
                case_correlation_id="REQ-001",
                occurred_at=datetime(2026, 11, 28, 5, 38, 11, 74589, tzinfo=timezone.utc),
                actor_external_id="sandbox-reviewer",
                actor_name="Elena Ruiz",
                decision_code="APPROVED",
                decision_name="Approved",
            )
        )


asyncio.run(main())
```

Publication creates the Case for a new source case ID. For an existing Case,
`create_case` adds a Movement and merges the `name:value` tags. All three
`report_*` methods accept optional `tags`. Tag matching ignores letter case
across the full pair, so one name can have several values. Omitted or empty
tags preserve existing tags.

Use `queue_operation="set"` with `queue_external_id` and an optional
`queue_name` to set the queue. Use `"clear"` and omit the ID and name to
clear that role. Omitting an operation leaves that role as it is. Use
`child_id` when a Decision applies to one item within the Case.

### Read configuration, receipts, and cases

`await ws.get_configuration()` returns the Workstream name, capture settings,
and catalogs. Use `configuration.states_for_system(system_id)` to read a
System's mapped states. Use the IDs from `configuration.resources` or
`await ws.list_resources()` for saved resources. For each actor, queue, or
assignee, provide either its Operon Resource ID or its external ID, with an
optional name.

A receipt acknowledges that Operon queued the event for publication.
`await ws.get_receipt(receipt.receipt_id)` checks its status while it is
available. Failed receipts include `failure_code`. Receipts can expire after
publication. When returned, `receipt.case_id` contains Operon's platform case ID. After publication you can also resolve your own ID with
`await ws.lookup_case_by_correlation_id("REQ-001")`. Use `await ws.list_cases()`
for recent activity and use a platform ID with `await ws.get_case(case_id)`
or `await ws.get_case_history(case_id)` for the published case and its history.

The history call returns `CASE_HISTORY_TOO_LARGE` if the history exceeds
the response limit.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Retrieve credentials
from a secret manager on the server.
Create the scoped M2M client as described in
[Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect).

A Participant link is optional for reporting case activity.

## Client lifecycle

Create one `OperonClient` per Operon credential configuration and reuse it for
the application's async lifetime. Call `init` once during startup to surface
authentication errors early. Client operations also initialize lazily, so do
not create or initialize a client for every request. The client
caches and renews access tokens automatically. Call `aclose` once during
application shutdown. In serverless code, create the client outside the handler
within the shared event-loop lifecycle; use separate clients for separate
credential sets.

## Development and packaging

Run the package checks from `python/operon_sdk`.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
black --check .
isort --check-only .
mypy .
```

These commands install and verify the local `operon-sdk` package.

Licensed under MIT.
