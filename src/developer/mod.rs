pub mod qh;
mod session;
pub mod v1;

pub use session::{DeveloperSession, RequestType};

#[macro_export]
macro_rules! developer_endpoint {
    ($endpoint:expr) => {
        format!("https://developerservices2.apple.com/services{}", $endpoint)
    };
}

// Apple apis restrict certain characters in app names
pub fn strip_invalid_chars(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphabetic()).collect()
}

pub async fn teams(
    session: &DeveloperSession,
    choose: impl FnOnce(Vec<String>) -> anyhow::Result<usize>,
) -> anyhow::Result<String> {
    let teams = session.signing_teams().await?;
    if teams.len() == 1 {
        return Ok(teams[0].team_id.clone());
    }

    let team_names: Vec<String> = teams
        .iter()
        .map(|team| {
            if team.is_personal() {
                format!(
                    "{} {} ({})",
                    crate::tr!("Personal Team gratuito ·"),
                    team.name,
                    team.team_id
                )
            } else {
                format!("{} ({})", team.name, team.team_id)
            }
        })
        .collect();

    let selection = choose(team_names)?;
    anyhow::ensure!(
        selection < teams.len(),
        crate::tr!("Invalid team selection")
    );

    Ok(teams[selection].team_id.clone())
}
