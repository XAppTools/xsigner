use reqwest::{
    RequestBuilder, Response,
    header::{CONTENT_TYPE, HeaderMap},
};

tokio::task_local! {
    pub static DIAGNOSTIC: ();
}

fn media_type(headers: &HeaderMap) -> &'static str {
    let Some(value) = headers.get(CONTENT_TYPE) else {
        return "-";
    };
    let mime = value
        .to_str()
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    [
        "text/xml",
        "text/html",
        "application/xml",
        "text/x-xml-plist",
        "application/x-xml-plist",
        "application/json",
        "application/octet-stream",
    ]
    .into_iter()
    .find(|known| mime.eq_ignore_ascii_case(known))
    .unwrap_or("other")
}

pub(super) fn apple_status(code: i64, hsc: Option<i64>) {
    if DIAGNOSTIC.try_with(|_| ()).is_ok() {
        match hsc {
            Some(status) => eprintln!("Apple hsc={status} ec={code}"),
            None => eprintln!("Apple ec={code}"),
        }
    }
}

/// Only used for validated GrandSlam and listTeams routes. Never print secrets or Location.
pub(crate) async fn send(
    stage: &'static str,
    builder: RequestBuilder,
) -> reqwest::Result<Response> {
    if DIAGNOSTIC.try_with(|_| ()).is_err() {
        return builder.send().await;
    }
    let (client, request) = builder.build_split();
    let request = request?;
    let url = request.url();
    eprintln!(
        "{stage} {} {}{} Content-Type={}",
        request.method(),
        url.host_str().unwrap_or("-"),
        url.path(),
        media_type(request.headers())
    );
    let response = client.execute(request).await?;
    let status = response.status();
    eprintln!(
        "HTTP {} Content-Type={} redirect={}",
        status.as_u16(),
        media_type(response.headers()),
        status.is_redirection()
    );
    Ok(response)
}

#[test]
fn diagnostic_never_echoes_arbitrary_content_types_or_parameters() {
    let mut headers = HeaderMap::new();
    assert_eq!(media_type(&headers), "-");
    headers.insert(CONTENT_TYPE, "text/HTML; private=value".parse().unwrap());
    assert_eq!(media_type(&headers), "text/html");
    headers.insert(CONTENT_TYPE, "private/value".parse().unwrap());
    assert_eq!(media_type(&headers), "other");
}
