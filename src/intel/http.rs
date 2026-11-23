//! Official-origin-only HTTP transport with deadlines, size limits and pacing.

use super::model::Source;
use super::store::RequestCache;
use anyhow::{Result, anyhow, bail, ensure};
use chrono::{DateTime, Utc};
use reqwest::header::{self, HeaderMap, HeaderValue};
use reqwest::{Client, StatusCode, Url};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::{Instant, sleep, sleep_until};

const MAX_BODY: usize = 32 * 1024 * 1024;
const MAX_RETRY_WAIT: Duration = Duration::from_secs(20);

pub(super) struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn cache(
        &self,
        now: DateTime<Utc>,
        previous: Option<&RequestCache>,
        missing: bool,
    ) -> RequestCache {
        let previous = previous.filter(|_| self.status == StatusCode::NOT_MODIFIED);
        let header_text = |key| {
            self.headers
                .get(key)
                .and_then(|v| v.to_str().ok())
                .filter(|v| v.len() <= 512 && !v.chars().any(char::is_control))
                .map(str::to_owned)
        };
        RequestCache {
            checked: now,
            etag: (!missing)
                .then(|| {
                    header_text(header::ETAG).or_else(|| previous.and_then(|p| p.etag.clone()))
                })
                .flatten(),
            last_modified: (!missing)
                .then(|| {
                    header_text(header::LAST_MODIFIED)
                        .or_else(|| previous.and_then(|p| p.last_modified.clone()))
                })
                .flatten(),
            missing,
        }
    }
}

pub(super) trait Fetch {
    async fn get(
        &mut self,
        source: Source,
        url: &Url,
        cached: Option<&RequestCache>,
    ) -> Result<Response>;
}

pub(super) struct Http {
    client: Client,
    nvd_key: Option<HeaderValue>,
    github_key: Option<HeaderValue>,
    invalid_nvd_key: bool,
    invalid_github_key: bool,
    next: BTreeMap<Source, Instant>,
}

impl Http {
    pub fn new() -> Result<Self> {
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(40))
            .user_agent(concat!(
                "syntrix/",
                env!("CARGO_PKG_VERSION"),
                " (advisory cache)"
            ))
            .build()
            .map_err(|_| anyhow!("could not initialize HTTPS transport"))?;
        let (nvd_key, invalid_nvd_key) = key("NVD_API_KEY", false);
        let (github_key, invalid_github_key) = key("GITHUB_TOKEN", true);
        Ok(Self {
            client,
            nvd_key,
            github_key,
            invalid_nvd_key,
            invalid_github_key,
            next: BTreeMap::new(),
        })
    }

    async fn pace(&mut self, source: Source) -> Result<()> {
        if let Some(slot) = self.next.get(&source) {
            let remaining = slot.saturating_duration_since(Instant::now());
            ensure!(
                remaining <= MAX_RETRY_WAIT,
                "upstream quota exhausted; retry in {} seconds",
                remaining.as_secs() + 1
            );
            sleep_until(*slot).await;
        }
        let ms = match source {
            Source::Nvd if self.nvd_key.is_some() => 650,
            Source::Nvd => 6_100,
            Source::Github => 1_100,
            _ => 300,
        };
        self.next
            .insert(source, Instant::now() + Duration::from_millis(ms));
        Ok(())
    }

    fn observe_quota(&mut self, source: Source, headers: &HeaderMap) {
        if source == Source::Github
            && headers
                .get("x-ratelimit-remaining")
                .is_some_and(|v| v == "0")
        {
            // The last successful request may consume the final slot. Do not
            // send the next page merely to learn the quota is already exhausted.
            let delay = retry_delay(StatusCode::FORBIDDEN, headers, Utc::now())
                .unwrap_or(Duration::from_secs(30))
                .min(Duration::from_secs(86_400));
            let until = Instant::now() + delay;
            self.next
                .entry(source)
                .and_modify(|slot| *slot = (*slot).max(until))
                .or_insert(until);
        }
    }
}

impl Fetch for Http {
    async fn get(
        &mut self,
        source: Source,
        url: &Url,
        cached: Option<&RequestCache>,
    ) -> Result<Response> {
        ensure!(
            official_url(source, url),
            "refused a non-official intelligence API URL"
        );
        ensure!(
            source != Source::Nvd || !self.invalid_nvd_key,
            "invalid NVD_API_KEY environment variable"
        );
        ensure!(
            source != Source::Github || !self.invalid_github_key,
            "invalid GITHUB_TOKEN environment variable"
        );
        for attempt in 0..=1 {
            self.pace(source).await?;
            let mut req = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json");
            if let Some(cached) = cached {
                if let Some(etag) = &cached.etag {
                    req = req.header(header::IF_NONE_MATCH, etag);
                }
                if let Some(last_modified) = &cached.last_modified {
                    req = req.header(header::IF_MODIFIED_SINCE, last_modified);
                }
            }
            match source {
                Source::Nvd => {
                    if let Some(key) = &self.nvd_key {
                        req = req.header("apikey", key.clone());
                    }
                }
                Source::Github => {
                    req = req.header("x-github-api-version", "2022-11-28");
                    if let Some(key) = &self.github_key {
                        req = req.header(header::AUTHORIZATION, key.clone());
                    }
                }
                _ => {}
            }
            let mut response = match req.send().await {
                Ok(r) => r,
                Err(_) if attempt == 0 => {
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
                Err(e) => return Err(transport_error(&e)),
            };
            let status = response.status();
            let headers = response.headers().clone();
            self.observe_quota(source, &headers);
            if matches!(status, StatusCode::NOT_MODIFIED | StatusCode::NOT_FOUND) {
                return Ok(Response {
                    status,
                    headers,
                    body: vec![],
                });
            }
            if status != StatusCode::OK {
                if let Some(delay) = retry_delay(status, &headers, Utc::now()) {
                    if attempt == 0 && delay <= MAX_RETRY_WAIT {
                        sleep(delay).await;
                        continue;
                    }
                    bail!(
                        "upstream HTTP {} (retry later; advertised delay {} seconds)",
                        status.as_u16(),
                        delay.as_secs()
                    );
                }
                if attempt == 0 && status.is_server_error() {
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
                bail!("upstream HTTP {}", status.as_u16());
            }
            ensure!(
                json_content(&headers),
                "upstream returned a non-JSON response"
            );
            ensure!(
                response
                    .content_length()
                    .is_none_or(|len| len <= MAX_BODY as u64),
                "upstream response exceeds size limit"
            );
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| transport_error(&e))? {
                ensure!(
                    body.len().saturating_add(chunk.len()) <= MAX_BODY,
                    "upstream response exceeds size limit"
                );
                body.extend_from_slice(&chunk);
            }
            return Ok(Response {
                status,
                headers,
                body,
            });
        }
        bail!("request retry budget exhausted")
    }
}

fn transport_error(e: &reqwest::Error) -> anyhow::Error {
    // Do not include upstream URLs, headers, bodies or reqwest's error chain.
    if e.is_timeout() {
        anyhow!("upstream request timed out")
    } else if e.is_connect() {
        anyhow!("could not connect to upstream using verified HTTPS")
    } else {
        anyhow!("upstream transport error")
    }
}

fn key(name: &str, bearer: bool) -> (Option<HeaderValue>, bool) {
    let Some(value) = std::env::var_os(name) else {
        return (None, false);
    };
    let Some(value) = value.to_str() else {
        return (None, true);
    };
    if value.is_empty() {
        return (None, false);
    }
    if value.len() > 512
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return (None, true);
    }
    let rendered = if bearer {
        format!("Bearer {value}")
    } else {
        value.to_owned()
    };
    let Ok(mut header) = HeaderValue::from_str(&rendered) else {
        return (None, true);
    };
    header.set_sensitive(true);
    (Some(header), false)
}

pub(super) fn official_url(source: Source, url: &Url) -> bool {
    let Ok(expected) = Url::parse(source.endpoint()) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str() == expected.host_str()
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && if source == Source::Ubuntu {
            url.query().is_none()
                && url
                    .path()
                    .strip_prefix(expected.path())
                    .and_then(|p| p.strip_suffix(".json"))
                    .is_some_and(|id| super::model::normalize_cve(id).as_deref() == Some(id))
        } else if matches!(source, Source::Cve | Source::Osv) {
            url.query().is_none()
                && url
                    .path()
                    .strip_prefix(expected.path())
                    .is_some_and(super::model::valid_id)
        } else {
            url.path() == expected.path()
        }
}

fn json_content(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim() == "application/json" || v.trim().ends_with("+json"))
}

fn retry_delay(status: StatusCode, headers: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    let value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let quota = status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::FORBIDDEN
            && (value("x-ratelimit-remaining") == Some("0") || value("retry-after").is_some());
    if !quota && status != StatusCode::SERVICE_UNAVAILABLE {
        return None;
    }
    if let Some(retry) = value("retry-after") {
        if let Ok(s) = retry.parse::<u64>() {
            return Some(Duration::from_secs(s));
        }
        if let Ok(at) = DateTime::parse_from_rfc2822(retry) {
            return Some(Duration::from_secs(
                (at.to_utc() - now).num_seconds().max(0) as u64,
            ));
        }
    }
    if quota && let Some(epoch) = value("x-ratelimit-reset").and_then(|v| v.parse::<i64>().ok()) {
        return Some(Duration::from_secs(
            epoch.saturating_sub(now.timestamp()).max(0) as u64,
        ));
    }
    Some(Duration::from_secs(if quota { 30 } else { 1 }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_official_origins_are_eligible_for_tokens() {
        for url in [
            "https://api.github.com.evil.test/advisories",
            "http://api.github.com/advisories",
            "https://test@api.github.com/advisories",
            "https://api.github.com:1234/advisories",
            "https://api.github.com/users",
            "https://api.github.com/advisories#fragment",
        ] {
            assert!(!official_url(Source::Github, &Url::parse(url).unwrap()));
        }
        assert!(official_url(
            Source::Github,
            &Url::parse("https://api.github.com/advisories?after=cursor").unwrap()
        ));
        assert!(!official_url(
            Source::Osv,
            &Url::parse("https://api.osv.dev/v1/vulns/foo%2fbar").unwrap()
        ));
    }

    #[tokio::test]
    async fn exhausted_successful_github_response_stops_more_pages_without_blocking_other_sources()
    {
        let mut client = Http::new().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
        headers.insert(
            "x-ratelimit-reset",
            HeaderValue::from_str(&(Utc::now().timestamp() + 120).to_string()).unwrap(),
        );
        client.observe_quota(Source::Github, &headers);
        assert!(client.pace(Source::Github).await.is_err());
        assert!(client.pace(Source::Kev).await.is_ok());
    }

    #[test]
    fn rate_limit_waits_are_bounded_by_policy_and_read_http_dates() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("retry-after", HeaderValue::from_static("3600"));
        assert!(
            retry_delay(StatusCode::TOO_MANY_REQUESTS, &headers, now).unwrap() > MAX_RETRY_WAIT
        );
        headers.insert(
            "retry-after",
            HeaderValue::from_str(
                &(now + chrono::TimeDelta::seconds(12))
                    .format("%a, %d %b %Y %T GMT")
                    .to_string(),
            )
            .unwrap(),
        );
        assert_eq!(
            retry_delay(StatusCode::SERVICE_UNAVAILABLE, &headers, now),
            Some(Duration::from_secs(12))
        );
        assert_eq!(retry_delay(StatusCode::BAD_REQUEST, &headers, now), None);
    }
}
