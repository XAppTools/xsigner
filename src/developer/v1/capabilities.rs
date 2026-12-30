use plist::Dictionary;
use serde::Deserialize;
use serde_json::json;

use super::{DeveloperSession, RequestType};
use crate::developer_endpoint;

use crate::SigningError as Error;
use std::collections::HashSet;

const FREE_DEVELOPER_ACCOUNT_UNALLOWED_CAPABILITIES: &[&str] = &[
    "AUTOFILL_CREDENTIAL_PROVIDER",
    "APPLE_ID_AUTH",
    "NETWORK_SLICING",
    "MERCHANT_ACCESSIBILITY_CONTROL",
    "ICLOUD",
    "ICLOUD_EXTENDED_SHARE_ACCESS",
    "IN_APP_PURCHASE",
    "JOURNALING_SUGGESTIONS",
    "MDM_MANAGED_ASSOCIATED_DOMAINS",
];

impl DeveloperSession {
    pub async fn v1_list_capabilities(&self, team: &String) -> Result<CapabilitiesResponse, Error> {
        let endpoint = developer_endpoint!("/v1/capabilities");

        let body = json!({
            "teamId": team,
            "urlEncodedQueryParams": "filter[platform]=IOS"
        });

        let response = self
            .v1_send_request(&endpoint, body, RequestType::Get)
            .await?;
        let response_data: CapabilitiesResponse = serde_json::from_value(response)?;

        Ok(response_data)
    }

    pub async fn v1_request_capabilities_for_entitlements(
        &self,
        team: &String,
        id: &String,
        entitlements: &Dictionary,
        preserve_capabilities: bool,
    ) -> Result<(), Error> {
        let capabilities = self.v1_list_capabilities(team).await?.data;
        let capabilities_to_enable =
            select_capabilities(&capabilities, entitlements, preserve_capabilities)?;
        self.v1_update_app_id(team, id, capabilities_to_enable)
            .await?;
        Ok(())
    }
}

// Both types are free. Use the actual IDs offered by Apple's team catalogue.
pub const HEALTH: &str = "com.apple.developer.healthkit";
pub const GROUPS: &str = "com.apple.security.application-groups";
pub const MULTICAST: &str = "com.apple.developer.networking.multicast";

fn select_capabilities(
    capabilities: &[Capability],
    entitlements: &Dictionary,
    preserve_capabilities: bool,
) -> Result<Vec<String>, Error> {
    let requested = |key: &str| match key {
        HEALTH | MULTICAST => {
            entitlements.get(key).and_then(plist::Value::as_boolean) == Some(true)
        }
        GROUPS => entitlements
            .get(key)
            .and_then(plist::Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        _ => entitlements.contains_key(key),
    };
    let mut ids = Vec::new();
    if preserve_capabilities {
        for (key, kind) in [
            (HEALTH, "HEALTHKIT"),
            (GROUPS, "APP_GROUPS"),
            (MULTICAST, ""),
        ] {
            if !requested(key) {
                continue;
            }
            let cap = capabilities.iter().find(|c| {
                (!kind.is_empty() && c.id == kind)
                    || c.attributes
                        .entitlements
                        .as_ref()
                        .is_some_and(|items| items.iter().any(|e| e.profile_key == key))
            });
            if let Some(cap) = cap {
                if !ids.contains(&cap.id) {
                    ids.push(cap.id.clone());
                }
            } else if key != MULTICAST {
                return Err(Error::Provisioning(crate::tr!(
                    "Apple team catalogue lacks {key}",
                )));
            }
        }
    }
    let entitlement_keys: HashSet<&str> = entitlements
        .keys()
        .map(|k| k.as_str())
        .filter(|k| requested(k))
        .collect();

    // Collect capability IDs that match entitlement keys and are allowed for free accounts
    let capabilities_to_enable: Vec<String> = capabilities
        .iter()
        .filter(|cap| !FREE_DEVELOPER_ACCOUNT_UNALLOWED_CAPABILITIES.contains(&cap.id.as_str()))
        .filter_map(|cap| {
            cap.attributes
                .entitlements
                .as_ref()?
                .iter()
                .find(|e| entitlement_keys.contains(e.profile_key.as_str()))
                .map(|_| cap.id.clone())
        })
        .collect();

    for id in capabilities_to_enable {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CapabilitiesResponse {
    pub data: Vec<Capability>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Capability {
    pub id: String,
    pub attributes: CapabilityAttributes,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityAttributes {
    pub entitlements: Option<Vec<CapabilityEntitlement>>,
    pub supports_wildcard: bool,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityEntitlement {
    pub profile_key: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_flags_do_not_request_capabilities_and_other_features_survive() {
        let caps:CapabilitiesResponse=serde_json::from_value(json!({"data":[
            {"id":"HEALTHKIT","attributes":{"supportsWildcard":false,"entitlements":[{"profileKey":HEALTH}]}},
            {"id":"ADDITIONAL","attributes":{"supportsWildcard":false,"entitlements":[{"profileKey":"example.feature"}]}}
        ]})).unwrap();
        let mut rights = Dictionary::new();
        rights.insert(HEALTH.into(), false.into());
        rights.insert("example.feature".into(), true.into());
        assert_eq!(
            select_capabilities(&caps.data, &rights, true).unwrap(),
            ["ADDITIONAL"]
        );
    }

    #[test]
    fn free_features_require_catalogue_and_multicast_is_not_invented() {
        let caps: CapabilitiesResponse = serde_json::from_value(json!({"data":[
            {"id":"HEALTHKIT","attributes":{"supportsWildcard":false}},
            {"id":"APP_GROUPS","attributes":{"supportsWildcard":false}}
        ]}))
        .unwrap();
        let mut rights = Dictionary::new();
        rights.insert(
            GROUPS.into(),
            plist::Value::Array(vec!["group.test".into()]),
        );
        assert_eq!(
            select_capabilities(&caps.data, &rights, true).unwrap(),
            ["APP_GROUPS"]
        );
        rights.insert(HEALTH.into(), true.into());
        rights.insert(MULTICAST.into(), true.into());
        assert_eq!(
            select_capabilities(&caps.data, &rights, true).unwrap(),
            ["HEALTHKIT", "APP_GROUPS"]
        );
        assert!(select_capabilities(&caps.data[1..], &rights, true).is_err());
    }
}
