use reqwest::Method;
use serde::{de::DeserializeOwned, Serialize};
use urlencoding::encode;

use crate::models::{
    Assignment, Decision, Movement, ObservationCaseDetail, ObservationCaseHistoryResponse,
    ObservationCaseSummary, ObservationCasesResponse, ObservationReceipt, ObservationResource,
    ObservationResourcesResponse, WorkstreamConfiguration,
};
use crate::{OperonClient, OperonError};

/// Reports and reads workflow activity using the credential's Workstream scope.
pub struct WorkstreamClient<'a> {
    client: &'a OperonClient,
    workstream_id: Option<&'a str>,
}

impl<'a> WorkstreamClient<'a> {
    pub(crate) fn new(client: &'a OperonClient, workstream_id: Option<&'a str>) -> Self {
        Self {
            client,
            workstream_id,
        }
    }

    /// Reports the opening movement and optional tags for a Case.
    pub async fn create_case(
        &self,
        opening: &Movement,
        tags: &[&str],
    ) -> Result<ObservationReceipt, OperonError> {
        self.report_movement(opening, tags).await
    }

    /// Reports a movement into a State. Pass an empty slice to omit Case tags.
    pub async fn report_movement(
        &self,
        movement: &Movement,
        tags: &[&str],
    ) -> Result<ObservationReceipt, OperonError> {
        self.report("movements", movement, tags).await
    }

    /// Reports queue or assignee changes. Pass an empty slice to omit Case tags.
    pub async fn report_assignment(
        &self,
        assignment: &Assignment,
        tags: &[&str],
    ) -> Result<ObservationReceipt, OperonError> {
        self.report("assignments", assignment, tags).await
    }

    /// Reports a case or item decision. Pass an empty slice to omit Case tags.
    pub async fn report_decision(
        &self,
        decision: &Decision,
        tags: &[&str],
    ) -> Result<ObservationReceipt, OperonError> {
        self.report("decisions", decision, tags).await
    }

    /// Gets the current status of a workflow event while its receipt is available.
    pub async fn get_receipt(&self, receipt_id: &str) -> Result<ObservationReceipt, OperonError> {
        self.get(&format!("receipts/{}", encode(receipt_id))).await
    }

    /// Gets the Workstream name, capture settings and catalogs.
    pub async fn get_configuration(&self) -> Result<WorkstreamConfiguration, OperonError> {
        self.get("configuration").await
    }

    /// Lists the saved resources in this Workstream.
    pub async fn list_resources(&self) -> Result<Vec<ObservationResource>, OperonError> {
        let response: ObservationResourcesResponse = self.get("resources").await?;
        Ok(response.resources)
    }

    /// Lists up to ten Cases, ordered by most recent activity.
    pub async fn list_cases(&self) -> Result<Vec<ObservationCaseSummary>, OperonError> {
        let response: ObservationCasesResponse = self.get("cases").await?;
        Ok(response.cases)
    }

    /// Gets a Case summary by its platform Case ID.
    pub async fn get_case(&self, case_id: &str) -> Result<ObservationCaseSummary, OperonError> {
        self.get(&case_path(case_id)?).await
    }

    /// Gets a Case summary by its exact source correlation ID.
    pub async fn lookup_case_by_correlation_id(
        &self,
        correlation_id: &str,
    ) -> Result<ObservationCaseSummary, OperonError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Lookup<'a> {
            correlation_id: &'a str,
        }

        self.client
            .observation_request(
                Method::POST,
                "cases/lookup",
                self.workstream_id,
                Some(&Lookup { correlation_id }),
            )
            .await
    }

    /// Gets a Case's details and full event history by its platform Case ID.
    pub async fn get_case_history(
        &self,
        case_id: &str,
    ) -> Result<ObservationCaseDetail, OperonError> {
        let response: ObservationCaseHistoryResponse = self
            .get(&format!("{}/history", case_path(case_id)?))
            .await?;
        Ok(response.case)
    }

    async fn get<R: DeserializeOwned>(&self, resource: &str) -> Result<R, OperonError> {
        self.client
            .observation_request(Method::GET, resource, self.workstream_id, None::<&()>)
            .await
    }

    async fn report<T: Serialize>(
        &self,
        resource: &str,
        report: &T,
        tags: &[&str],
    ) -> Result<ObservationReceipt, OperonError> {
        #[derive(Serialize)]
        struct Report<'a, T> {
            #[serde(flatten)]
            event: &'a T,
            #[serde(skip_serializing_if = "<[_]>::is_empty")]
            tags: &'a [&'a str],
        }

        self.client
            .observation_request(
                Method::POST,
                resource,
                self.workstream_id,
                Some(&Report {
                    event: report,
                    tags,
                }),
            )
            .await
    }
}

fn case_path(case_id: &str) -> Result<String, OperonError> {
    if case_id.trim().is_empty() || matches!(case_id, "." | "..") {
        return Err(OperonError::validation("invalid platform Case ID"));
    }
    Ok(format!("cases/{}", encode(case_id)))
}
