use plist::{Dictionary, Integer, Value};
use serde::Deserialize;

use crate::SigningError as Error;

use super::{DeveloperSession, QHResponseMeta};
use crate::developer::strip_invalid_chars;
use crate::developer_endpoint;

impl DeveloperSession {
    pub async fn qh_list_app_ids(&self, team_id: &String) -> Result<AppIDsResponse, Error> {
        let endpoint = developer_endpoint!("/QH65B2/ios/listAppIds.action");

        let mut body = Dictionary::new();
        body.insert("teamId".to_string(), Value::String(team_id.clone()));

        let response = self.qh_send_request(&endpoint, Some(body)).await?;
        let response_data: AppIDsResponse = plist::from_value(&Value::Dictionary(response))?;

        Ok(response_data)
    }

    pub async fn qh_add_app_id(
        &self,
        team_id: &String,
        name: &String,
        identifier: &String,
    ) -> Result<AppIDResponse, Error> {
        let endpoint = developer_endpoint!("/QH65B2/ios/addAppId.action");

        let mut body = Dictionary::new();
        body.insert("teamId".to_string(), Value::String(team_id.clone()));
        body.insert("name".to_string(), Value::String(strip_invalid_chars(name)));
        body.insert("identifier".to_string(), Value::String(identifier.clone()));

        let response = self.qh_send_request(&endpoint, Some(body)).await?;
        let response_data: AppIDResponse = plist::from_value(&Value::Dictionary(response))?;

        Ok(response_data)
    }

    pub async fn qh_get_app_id(
        &self,
        team_id: &String,
        identifier: &String,
    ) -> Result<Option<AppID>, Error> {
        let response_data = self.qh_list_app_ids(team_id).await?;

        let app_id = response_data
            .app_ids
            .into_iter()
            .find(|app| app.identifier == *identifier);

        Ok(app_id)
    }

    pub async fn qh_ensure_app_id(
        &self,
        team_id: &String,
        name: &String,
        identifier: &String,
    ) -> Result<AppID, Error> {
        if let Some(app_id) = self.qh_get_app_id(team_id, identifier).await? {
            Ok(app_id)
        } else {
            let response = self.qh_add_app_id(team_id, name, identifier).await?;
            Ok(response.app_id)
        }
    }
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AppIDsResponse {
    pub app_ids: Vec<AppID>,
    #[serde(flatten)]
    pub meta: QHResponseMeta,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AppIDResponse {
    pub app_id: AppID,
    #[serde(flatten)]
    pub meta: QHResponseMeta,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AppID {
    pub app_id_id: String,
    name: String,
    app_id_platform: String,
    prefix: String,
    pub identifier: String,
    is_wild_card: bool,
    is_duplicate: bool,
    features: Features,
    enabled_features: Option<Vec<String>>,
    is_dev_push_enabled: bool,
    is_prod_push_enabled: bool,
    associated_application_groups_count: Option<Integer>,
    associated_cloud_containers_count: Option<Integer>,
    associated_identifiers_count: Option<Integer>,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct Features {
    push: bool,
    i_cloud: bool,
    in_app_purchase: bool,
    game_center: bool,
    passbook: bool,
    data_protection: String,
    home_kit: bool,
    cloud_kit_version: Integer,
}
