pub mod app_ids;
pub mod capabilities;

use serde::Deserialize;

use crate::developer::{DeveloperSession, RequestType};

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct V1ErrorResponse {
    pub errors: Vec<V1ErrorDetail>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct V1ErrorDetail {
    pub code: String,
    pub detail: Option<String>,
    pub id: String,
    pub result_code: i64,
    pub status: String,
    pub title: Option<String>,
}

impl V1ErrorDetail {
    pub fn to_error(&self, url: String) -> crate::SigningError {
        let message = self
            .detail
            .as_ref()
            .or(self.title.as_ref())
            .cloned()
            .unwrap_or_else(|| crate::tr!("Unknown API error").to_string());

        crate::SigningError::DeveloperApi {
            url,
            result_code: self.result_code,
            http_code: self.status.parse().ok(),
            message,
        }
    }
}
