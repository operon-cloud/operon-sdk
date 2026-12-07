"""Report and read case activity in the credential's Workstream."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Optional
from urllib.parse import quote

from .errors import ValidationError
from .observations import (
    Assignment,
    Decision,
    FlatObservationEvent,
    Movement,
    ObservationCaseDetail,
    ObservationCaseSummary,
    ObservationResource,
    Receipt,
    WorkstreamConfiguration,
    _ObservationCaseHistoryResponse,
    _ObservationCasesResponse,
    _ObservationResourcesResponse,
)

if TYPE_CHECKING:
    from .client import OperonClient


class WorkstreamClient:
    """Use the source Workstream associated with the client's credential."""

    def __init__(self, client: OperonClient, *, _workstream_id: Optional[str] = None) -> None:
        self._client = client
        self._workstream_id = _workstream_id

    async def create_case(self, opening: Movement, tags: Optional[Sequence[str]] = None) -> Receipt:
        """Report an opening movement that creates the case and adds its tags upon publication."""
        return await self.report_movement(opening, tags)

    async def report_movement(
        self, movement: Movement, tags: Optional[Sequence[str]] = None
    ) -> Receipt:
        return await self._report("movements", movement, tags)

    async def report_assignment(
        self, assignment: Assignment, tags: Optional[Sequence[str]] = None
    ) -> Receipt:
        return await self._report("assignments", assignment, tags)

    async def report_decision(
        self, decision: Decision, tags: Optional[Sequence[str]] = None
    ) -> Receipt:
        return await self._report("decisions", decision, tags)

    async def _report(
        self, resource: str, event: FlatObservationEvent, tags: Optional[Sequence[str]]
    ) -> Receipt:
        return await self._client._submit_observation(resource, self._workstream_id, event, tags)

    async def get_receipt(self, receipt_id: str) -> Receipt:
        return Receipt.model_validate(
            await self._request("GET", f"receipts/{quote(receipt_id, safe='')}")
        )

    async def get_configuration(self) -> WorkstreamConfiguration:
        return WorkstreamConfiguration.model_validate(await self._request("GET", "configuration"))

    async def list_resources(self) -> list[ObservationResource]:
        return _ObservationResourcesResponse.model_validate(
            await self._request("GET", "resources")
        ).resources

    async def list_cases(self) -> list[ObservationCaseSummary]:
        """List up to ten cases in order of most recent activity."""
        return _ObservationCasesResponse.model_validate(await self._request("GET", "cases")).cases

    async def get_case(self, case_id: str) -> ObservationCaseSummary:
        """Look up a platform case ID. An absent case raises an API error with status 404."""
        return ObservationCaseSummary.model_validate(
            await self._request("GET", _case_path(case_id))
        )

    async def lookup_case_by_correlation_id(self, correlation_id: str) -> ObservationCaseSummary:
        """Look up an exact source correlation ID. An absent case raises an API error with status 404."""
        return ObservationCaseSummary.model_validate(
            await self._request("POST", "cases/lookup", {"correlationId": correlation_id})
        )

    async def get_case_history(self, case_id: str) -> ObservationCaseDetail:
        return _ObservationCaseHistoryResponse.model_validate(
            await self._request("GET", f"{_case_path(case_id)}/history")
        ).case

    async def _request(
        self, method: str, resource: str, body: Optional[dict[str, Any]] = None
    ) -> Any:
        response = await self._client._observation_request(
            method, resource, self._workstream_id, body
        )
        return response.json()


def _case_path(case_id: str) -> str:
    if not case_id.strip() or case_id in {".", ".."}:
        raise ValidationError("invalid platform Case ID")
    return f"cases/{quote(case_id, safe='')}"
