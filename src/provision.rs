use std::fs;
use std::path::{Path, PathBuf};

use crate::SigningError as Error;
use plist::{Date, Dictionary, Value};

use super::MachO;

#[derive(Clone)]
pub struct MobileProvision {
    pub data: Vec<u8>,
    entitlements: Dictionary,
    expiration_date: Date,
    uuid: Option<String>,
}

impl MobileProvision {
    pub fn load_with_path<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let path = path.as_ref();
        let data = fs::read(path)?;

        Self::load_with_bytes(data)
    }

    pub fn load_with_bytes(data: Vec<u8>) -> Result<Self, Error> {
        let plist = Self::profile_plist(&data)?;
        let entitlements = plist
            .get("Entitlements")
            .and_then(Value::as_dictionary)
            .cloned()
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;
        let expiration_date = plist
            .get("ExpirationDate")
            .and_then(Value::as_date)
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;
        let uuid = plist
            .get("UUID")
            .and_then(Value::as_string)
            .filter(|id| uuid::Uuid::parse_str(id).is_ok())
            .map(str::to_owned);

        Ok(Self {
            data,
            entitlements,
            expiration_date,
            uuid,
        })
    }

    pub fn merge_entitlements(
        &mut self,
        binary_path: PathBuf,
        new_application_id: &str,
    ) -> Result<(), Error> {
        let macho = MachO::new(&binary_path)?;
        // An unsigned executable can have no entitlement slot. Never invent requested rights.
        let empty = Dictionary::new();
        let binary_entitlements = macho.entitlements().as_ref().unwrap_or(&empty);

        merge_entitlements(
            &mut self.entitlements,
            binary_entitlements,
            new_application_id,
        );
        Ok(())
    }

    pub fn entitlements(&self) -> &Dictionary {
        &self.entitlements
    }

    pub fn expiration_date(&self) -> &Date {
        &self.expiration_date
    }

    pub fn entitlements_as_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut buf = Vec::new();
        Value::Dictionary(self.entitlements.clone()).to_writer_xml(&mut buf)?;
        Ok(buf)
    }

    pub fn bundle_id(&self) -> Option<String> {
        let app_id = self
            .entitlements
            .get("application-identifier")?
            .as_string()?;

        let re = regex::Regex::new(TEAM_ID_REGEX).ok()?;
        let bundle_id = re.replace(app_id, "").to_string();

        Some(bundle_id)
    }

    pub fn uuid(&self) -> Option<&str> {
        self.uuid.as_deref()
    }

    pub fn profile_plist(data: &[u8]) -> Result<Dictionary, Error> {
        let start = data
            .windows(6)
            .position(|w| w == b"<plist")
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;
        let end = data
            .windows(8)
            .rposition(|w| w == b"</plist>")
            .ok_or(Error::ProvisioningEntitlementsUnknown)?
            + 8;
        let plist_data = data
            .get(start..end)
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;
        let plist = plist::Value::from_reader_xml(plist_data)?;

        plist
            .into_dictionary()
            .ok_or(Error::ProvisioningEntitlementsUnknown)
    }
}

const TEAM_ID_REGEX: &str = r"^[A-Z0-9]{10}\.";

fn merge_entitlements(base: &mut Dictionary, additions: &Dictionary, app_id: &str) {
    fn replace_wildcard(value: &mut Value, app_id: &str) {
        match value {
            Value::String(s) if s.contains('*') => *s = s.replace('*', app_id),
            Value::Array(items) => {
                for item in items {
                    replace_wildcard(item, app_id);
                }
            }
            Value::Dictionary(dict) => {
                for item in dict.values_mut() {
                    replace_wildcard(item, app_id);
                }
            }
            _ => {}
        }
    }

    let team = base
        .get("com.apple.developer.team-identifier")
        .and_then(Value::as_string)
        .map(str::to_owned);
    for value in base.values_mut() {
        replace_wildcard(value, app_id);
    }

    const GROUPS: &str = "keychain-access-groups";
    if let Some(Value::Array(groups)) = additions.get(GROUPS) {
        base.insert(GROUPS.into(), Value::Array(groups.clone()));
    }
    if let Some(Value::Array(groups)) = base.get_mut(GROUPS) {
        let prefix = regex::Regex::new(TEAM_ID_REGEX).unwrap();
        groups.retain_mut(|group| {
            let Value::String(name) = group else {
                return false;
            };
            let Some(found) = prefix.find(name) else {
                return false;
            };
            if let Some(team) = &team {
                name.replace_range(..found.end() - 1, team);
            }
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_expands_profile_wildcards_and_reassigns_valid_binary_groups() {
        let mut profile = Dictionary::new();
        profile.insert(
            "com.apple.developer.team-identifier".into(),
            "TEAM123456".into(),
        );
        profile.insert("nested".into(), Value::Array(vec!["team.*".into()]));
        profile.insert(
            "keychain-access-groups".into(),
            Value::Array(vec!["TEAM123456.*".into()]),
        );
        let mut binary = Dictionary::new();
        binary.insert(
            "keychain-access-groups".into(),
            Value::Array(vec![
                "OLD1234567.shared".into(),
                "com.apple.token".into(),
                Value::Boolean(false),
            ]),
        );
        merge_entitlements(&mut profile, &binary, "example.app");
        assert_eq!(
            profile["nested"],
            Value::Array(vec!["team.example.app".into()])
        );
        assert_eq!(
            profile["keychain-access-groups"],
            Value::Array(vec!["TEAM123456.shared".into()])
        );
    }
}
