from __future__ import annotations

"""Shared transaction wire serialization for client and PAT submission."""

from datetime import datetime
from typing import Any, Dict

from .models import TransactionRequest


def build_transaction_submission(
    request: TransactionRequest,
    payload_hash: str,
    timestamp: datetime,
) -> Dict[str, Any]:
    """Build the hash-only API body while omitting absent optional values."""

    body: Dict[str, Any] = {
        "correlationId": request.correlation_id.strip(),
        "workstreamId": request.workstream_id.strip(),
        "interactionId": request.interaction_id.strip(),
        "timestamp": timestamp.isoformat(),
        "sourceDid": request.source_did.strip(),
        "targetDid": request.target_did.strip(),
        "signature": request.signature.model_dump(by_alias=True, exclude_none=True),
        "payloadHash": payload_hash,
    }

    optional_strings = {
        "roiClassification": request.roi_classification,
        "state": request.state,
        "stateId": request.state_id,
        "stateLabel": request.state_label,
        "label": request.label,
        "actorExternalId": request.actor_external_id,
        "actorExternalDisplayName": request.actor_external_display_name,
        "actorExternalSource": request.actor_external_source,
        "assigneeExternalId": request.assignee_external_id,
        "assigneeExternalDisplayName": request.assignee_external_display_name,
        "assigneeExternalSource": request.assignee_external_source,
        "customerId": request.customer_id,
        "workspaceId": request.workspace_id,
        "createdBy": request.created_by,
    }
    body.update({key: value.strip() for key, value in optional_strings.items() if value.strip()})

    optional_numbers = {
        "roiCost": request.roi_cost,
        "roiTime": request.roi_time,
        "roiBaseCost": request.roi_base_cost,
        "roiBaseTime": request.roi_base_time,
        "roiCostSaving": request.roi_cost_saving,
        "roiTimeSaving": request.roi_time_saving,
    }
    body.update({key: value for key, value in optional_numbers.items() if value != 0})

    if request.active_time_seconds is not None:
        body["activeTimeSeconds"] = request.active_time_seconds

    tags = [tag.strip() for tag in request.tags if tag.strip()]
    if tags:
        body["tags"] = tags

    return body


__all__ = ["build_transaction_submission"]
