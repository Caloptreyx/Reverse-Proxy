use super::{DnsProvider, DnsRecordInput, DnsRecordType, StoredRecord, http_client};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, LazyLock},
};

/// PowerDNS Authoritative only ever exposes the `localhost` server.
const SERVER_ID: &str = "localhost";

/// Default TTL when creating a new RRset.
const AUTO_TTL: u64 = 300;

/// Stored (encrypted) credential: the API is self-hosted, so the base URL is
/// part of the credential alongside the key.
#[derive(Deserialize)]
struct Credential {
    api_url: String,
    api_key: String,
}

/// PowerDNS has no per-record IDs — records live in RRsets keyed by name and
/// type. Encode the identifying tuple as JSON so deletion is unambiguous.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct RecordKey {
    #[serde(rename = "type")]
    record_type: DnsRecordType,
    name: String,
    content: String,
}

impl RecordKey {
    fn encode(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    fn decode(id: &str) -> anyhow::Result<Self> {
        serde_json::from_str(id)
            .map_err(|_| anyhow::anyhow!("powerdns: malformed record id `{id}`"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PdnsRecord {
    content: String,
    #[serde(default)]
    disabled: bool,
}

#[derive(Clone, Debug)]
struct ExistingRrset {
    records: Vec<PdnsRecord>,
    ttl: Option<u64>,
    comments: Vec<serde_json::Value>,
}

type RrsetLockKey = (String, String, DnsRecordType);

static RRSET_LOCKS: LazyLock<std::sync::Mutex<HashMap<RrsetLockKey, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn rrset_lock(
    zone_url: &str,
    name: &str,
    record_type: DnsRecordType,
) -> Arc<tokio::sync::Mutex<()>> {
    let key = (zone_url.to_string(), name.to_ascii_lowercase(), record_type);
    let mut map = RRSET_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 256 {
        map.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    Arc::clone(
        map.entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

pub struct PowerDnsProvider {
    /// `{api_url}/api/v1/servers/localhost/zones/{percent_encoded_zone}.`
    zone_url: String,
    key: String,
}

impl PowerDnsProvider {
    pub fn new(zone: &str, credential: &str) -> anyhow::Result<Self> {
        let credential: Credential = serde_json::from_str(credential).map_err(|_| {
            anyhow::anyhow!("powerdns: credential must be JSON with `api_url` and `api_key`")
        })?;

        let api_url = normalize_api_url(&credential.api_url)?;
        if credential.api_key.is_empty() {
            return Err(anyhow::anyhow!("powerdns: api key is empty"));
        }

        let canonical_zone = validate_and_canonicalize_zone(zone)?;
        let zone_url = build_zone_url(&api_url, &canonical_zone)?;

        Ok(Self {
            zone_url,
            key: credential.api_key,
        })
    }

    fn request(&self, method: reqwest::Method) -> reqwest::RequestBuilder {
        http_client()
            .request(method, &self.zone_url)
            .header("X-API-Key", &self.key)
    }

    /// The zone with its RRsets, filtered by `query` where the server
    /// supports it. `Ok(None)` if the zone does not exist.
    async fn zone(&self, query: &[(&str, &str)]) -> anyhow::Result<Option<serde_json::Value>> {
        let response = self
            .request(reqwest::Method::GET)
            .query(query)
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Self::response_error(response).await);
        }

        Ok(Some(response.json().await?))
    }

    /// Current records (preserving `disabled` flags), TTL, and comments of one
    /// RRset. `Ok(None)` if the zone does not exist.
    async fn rrset(
        &self,
        name: &str,
        record_type: DnsRecordType,
    ) -> anyhow::Result<Option<ExistingRrset>> {
        let type_str = format!("{record_type:?}");
        // Older PowerDNS versions ignore the filter and return every RRset,
        // hence the client-side filter below.
        let Some(body) = self
            .zone(&[("rrset_name", name), ("rrset_type", type_str.as_str())])
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(parse_rrset(&body, name, record_type)))
    }

    async fn patch(&self, rrset: serde_json::Value) -> anyhow::Result<()> {
        let response = self
            .request(reqwest::Method::PATCH)
            .json(&serde_json::json!({ "rrsets": [rrset] }))
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(Self::response_error(response).await);
        }

        Ok(())
    }

    /// Extracts the `error` field from a failed PowerDNS response.
    async fn response_error(response: reqwest::Response) -> anyhow::Error {
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap_or_default();

        let message = body["error"].as_str().unwrap_or_default();

        anyhow::anyhow!(
            "powerdns: {}",
            if message.is_empty() {
                format!("request failed with status {status}")
            } else {
                message.to_string()
            }
        )
    }
}

/// Validates and normalizes the PowerDNS webserver root URL. Accepts with or
/// without a trailing `/` or `/api/v1`, and rejects query strings, fragments,
/// and embedded userinfo.
pub(crate) fn normalize_api_url(url: &str) -> anyhow::Result<String> {
    let parsed = reqwest::Url::parse(url.trim())
        .map_err(|err| anyhow::anyhow!("powerdns: invalid api url: {err}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow::anyhow!("powerdns: api url must be http or https"));
    }
    if parsed.host_str().is_none() {
        return Err(anyhow::anyhow!("powerdns: api url must include a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow::anyhow!(
            "powerdns: api url must not contain userinfo"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(anyhow::anyhow!(
            "powerdns: api url must not contain a query or fragment"
        ));
    }

    let url = parsed.as_str().trim_end_matches('/');
    let url = url.strip_suffix("/api/v1").unwrap_or(url);
    Ok(url.trim_end_matches('/').to_string())
}

/// Validates a DNS zone name (no path traversal or illegal characters) and
/// returns its canonical lowercase form with a trailing dot.
pub(crate) fn validate_and_canonicalize_zone(zone: &str) -> anyhow::Result<String> {
    let trimmed = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(anyhow::anyhow!("powerdns: invalid zone name `{zone}`"));
    }
    if !trimmed.is_ascii()
        || trimmed
            .split('.')
            .any(|label| !crate::rules::domain::LABEL_REGEX.is_match(label))
    {
        return Err(anyhow::anyhow!("powerdns: invalid zone name `{zone}`"));
    }
    Ok(format!("{trimmed}."))
}

fn build_zone_url(api_url: &str, canonical_zone: &str) -> anyhow::Result<String> {
    let mut url = reqwest::Url::parse(api_url)
        .map_err(|err| anyhow::anyhow!("powerdns: invalid api url: {err}"))?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("powerdns: api url cannot be a base"))?;
        segments.pop_if_empty();
        segments.extend(["api", "v1", "servers", SERVER_ID, "zones", canonical_zone]);
    }
    Ok(url.into())
}

/// Absolute DNS name with the trailing dot PowerDNS requires.
fn canonical(name: &str) -> String {
    let name = name.trim();
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// Record content in PowerDNS zone-file format.
pub(crate) fn record_content(record: &DnsRecordInput) -> String {
    match record.record_type {
        DnsRecordType::A | DnsRecordType::AAAA => record.content.clone(),
        DnsRecordType::CNAME => canonical(&record.content),
    }
}

/// Whether two content strings denote the same record. PowerDNS normalizes
/// what it stores (IPv6 compression, name case), so compare semantically.
pub(crate) fn content_matches(record_type: DnsRecordType, a: &str, b: &str) -> bool {
    match record_type {
        DnsRecordType::A | DnsRecordType::AAAA => {
            match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
                (Ok(a), Ok(b)) => a == b,
                _ => a == b,
            }
        }
        DnsRecordType::CNAME => a.eq_ignore_ascii_case(b),
    }
}

fn parse_rrset(
    body: &serde_json::Value,
    name: &str,
    record_type: DnsRecordType,
) -> ExistingRrset {
    let type_str = format!("{record_type:?}");
    let Some(rrset) = body["rrsets"].as_array().and_then(|rrsets| {
        rrsets.iter().find(|rrset| {
            rrset["type"] == type_str.as_str()
                && rrset["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
    }) else {
        return ExistingRrset {
            records: Vec::new(),
            ttl: None,
            comments: Vec::new(),
        };
    };

    let records = rrset["records"]
        .as_array()
        .map(|records| {
            records
                .iter()
                .filter_map(|record| {
                    let content = record["content"].as_str()?.to_string();
                    let disabled = record["disabled"].as_bool().unwrap_or(false);
                    Some(PdnsRecord { content, disabled })
                })
                .collect()
        })
        .unwrap_or_default();

    let comments = rrset["comments"].as_array().cloned().unwrap_or_default();

    ExistingRrset {
        records,
        ttl: rrset["ttl"].as_u64(),
        comments,
    }
}

/// PATCH rrset replacing the whole RRset while preserving sibling `disabled`
/// flags and existing comments.
fn replace_rrset(
    name: &str,
    record_type: DnsRecordType,
    ttl: u64,
    records: &[PdnsRecord],
    comments: &[serde_json::Value],
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "name": name,
        "type": format!("{record_type:?}"),
        "ttl": ttl,
        "changetype": "REPLACE",
        "records": records,
    });
    if !comments.is_empty() {
        body["comments"] = serde_json::Value::Array(comments.to_vec());
    }
    body
}

/// Whether a zone response has an RRset with records (of any type) named
/// `name` (canonical). RRsets that only carry comments don't count.
pub(crate) fn has_records_named(zone: &serde_json::Value, name: &str) -> bool {
    zone["rrsets"].as_array().is_some_and(|rrsets| {
        rrsets.iter().any(|rrset| {
            rrset["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
                && rrset["records"]
                    .as_array()
                    .is_some_and(|records| !records.is_empty())
        })
    })
}

#[async_trait::async_trait]
impl DnsProvider for PowerDnsProvider {
    async fn name_in_use(&self, fqdn: &str) -> anyhow::Result<bool> {
        let name = canonical(fqdn);
        // Older PowerDNS versions ignore the filter and return every RRset
        let zone = self
            .zone(&[("rrset_name", name.as_str())])
            .await?
            .ok_or_else(|| anyhow::anyhow!("powerdns: zone not found"))?;
        Ok(has_records_named(&zone, &name))
    }

    async fn create_record(&self, record: &DnsRecordInput) -> anyhow::Result<StoredRecord> {
        let name = canonical(&record.name);
        let content = record_content(record);

        let lock = rrset_lock(&self.zone_url, &name, record.record_type);
        let _guard = lock.lock().await;

        let mut existing = self
            .rrset(&name, record.record_type)
            .await?
            .ok_or_else(|| anyhow::anyhow!("powerdns: zone not found"))?;
        if existing
            .records
            .iter()
            .any(|r| content_matches(record.record_type, &r.content, &content))
        {
            return Err(anyhow::anyhow!(
                "powerdns: {:?} record {name} {content} already exists",
                record.record_type
            ));
        }

        existing.records.push(PdnsRecord {
            content: content.clone(),
            disabled: false,
        });

        let ttl = existing.ttl.unwrap_or(AUTO_TTL);
        self.patch(replace_rrset(
            &name,
            record.record_type,
            ttl,
            &existing.records,
            &existing.comments,
        ))
        .await?;

        let id = RecordKey {
            record_type: record.record_type,
            name,
            content,
        }
        .encode()?;

        Ok(StoredRecord {
            id,
            record_type: record.record_type,
        })
    }

    async fn delete_record(&self, id: &str) -> anyhow::Result<()> {
        let key = RecordKey::decode(id)?;

        let lock = rrset_lock(&self.zone_url, &key.name, key.record_type);
        let _guard = lock.lock().await;

        let Some(existing) = self.rrset(&key.name, key.record_type).await? else {
            return Ok(());
        };
        let remaining: Vec<PdnsRecord> = existing
            .records
            .iter()
            .filter(|r| !content_matches(key.record_type, &r.content, &key.content))
            .cloned()
            .collect();
        if remaining.len() == existing.records.len() {
            return Ok(());
        }

        let rrset = if remaining.is_empty() {
            serde_json::json!({
                "name": key.name,
                "type": format!("{:?}", key.record_type),
                "changetype": "DELETE",
            })
        } else {
            replace_rrset(
                &key.name,
                key.record_type,
                existing.ttl.unwrap_or(AUTO_TTL),
                &remaining,
                &existing.comments,
            )
        };

        self.patch(rrset).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(record_type: DnsRecordType, content: &str) -> DnsRecordInput {
        DnsRecordInput {
            record_type,
            name: "play.example.com".to_string(),
            content: content.to_string(),
        }
    }

    #[test]
    fn api_url_validation_and_normalization() {
        for url in [
            "http://127.0.0.1:8081",
            "http://127.0.0.1:8081/",
            "http://127.0.0.1:8081/api/v1",
            "http://127.0.0.1:8081/api/v1/",
            "https://dns.example.com/pdns/api/v1/",
        ] {
            let normalized = normalize_api_url(url).unwrap();
            assert!(!normalized.ends_with('/'));
            assert!(!normalized.ends_with("/api/v1"));
        }
        assert_eq!(
            normalize_api_url("http://127.0.0.1:8081/api/v1/").unwrap(),
            "http://127.0.0.1:8081"
        );
        for bad in [
            "ftp://127.0.0.1",
            "127.0.0.1:8081",
            "http://user:pass@127.0.0.1:8081",
            "http://user@127.0.0.1:8081",
            "http://127.0.0.1:8081?foo=bar",
            "http://127.0.0.1:8081#frag",
        ] {
            assert!(normalize_api_url(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn zone_validation_rejects_traversal_and_canonicalizes() {
        assert_eq!(
            validate_and_canonicalize_zone("Example.COM").unwrap(),
            "example.com."
        );
        assert_eq!(
            validate_and_canonicalize_zone("sub.example.com.").unwrap(),
            "sub.example.com."
        );
        for bad in [
            "",
            ".",
            "../other",
            "example.com/zones",
            "example.com?a=b",
            "example.com#x",
            "-bad.example.com",
            "bad..example.com",
            "space .example.com",
        ] {
            assert!(validate_and_canonicalize_zone(bad).is_err(), "{bad}");
        }

        let provider = PowerDnsProvider::new(
            "Example.COM",
            r#"{"api_url":"http://127.0.0.1:8081/api/v1","api_key":"secret"}"#,
        )
        .unwrap();
        assert_eq!(
            provider.zone_url,
            "http://127.0.0.1:8081/api/v1/servers/localhost/zones/example.com."
        );
    }

    #[test]
    fn content_formats_and_matches() {
        assert_eq!(
            record_content(&record(DnsRecordType::A, "203.0.113.10")),
            "203.0.113.10"
        );
        assert_eq!(
            record_content(&record(DnsRecordType::AAAA, "2001:db8::1")),
            "2001:db8::1"
        );
        assert_eq!(
            record_content(&record(DnsRecordType::CNAME, "proxy.example.net")),
            "proxy.example.net."
        );
        assert_eq!(
            record_content(&record(DnsRecordType::CNAME, "proxy.example.net.")),
            "proxy.example.net."
        );

        assert!(content_matches(
            DnsRecordType::AAAA,
            "2001:db8::1",
            "2001:0db8:0000::0001"
        ));
        assert!(content_matches(
            DnsRecordType::CNAME,
            "PROXY.example.com.",
            "proxy.example.com."
        ));
    }

    #[test]
    fn has_records_named_skips_comment_only_rrsets() {
        let zone = serde_json::json!({
            "name": "example.com.",
            "rrsets": [
                { "name": "Play.example.com.", "type": "A", "ttl": 300,
                  "records": [{ "content": "198.51.100.1", "disabled": false }] },
                { "name": "disabled.example.com.", "type": "TXT", "ttl": 300,
                  "records": [{ "content": "\"x\"", "disabled": true }] },
                { "name": "comment-only.example.com.", "type": "A", "records": [],
                  "comments": [{ "content": "kept", "account": "" }] },
            ],
        });
        assert!(has_records_named(&zone, "play.example.com."));
        assert!(has_records_named(&zone, "disabled.example.com."));
        assert!(!has_records_named(&zone, "comment-only.example.com."));
        assert!(!has_records_named(&zone, "free.example.com."));
        assert!(!has_records_named(&serde_json::json!({}), "play.example.com."));
    }

    #[test]
    fn parse_and_replace_rrset_preserves_disabled_and_comments() {
        let zone = serde_json::json!({
            "rrsets": [{
                "name": "Play.example.com.",
                "type": "A",
                "ttl": 600,
                "records": [
                    { "content": "198.51.100.1", "disabled": true },
                    { "content": "198.51.100.2", "disabled": false }
                ],
                "comments": [
                    { "content": "keep me", "account": "admin", "modified_at": 1700000000 }
                ]
            }]
        });

        let parsed = parse_rrset(&zone, "play.example.com.", DnsRecordType::A);
        assert_eq!(parsed.ttl, Some(600));
        assert_eq!(parsed.records.len(), 2);
        assert!(parsed.records[0].disabled);
        assert!(!parsed.records[1].disabled);
        assert_eq!(parsed.comments.len(), 1);

        let remaining: Vec<_> = parsed
            .records
            .into_iter()
            .filter(|r| !content_matches(DnsRecordType::A, &r.content, "198.51.100.2"))
            .collect();
        let patch = replace_rrset(
            "play.example.com.",
            DnsRecordType::A,
            parsed.ttl.unwrap(),
            &remaining,
            &parsed.comments,
        );
        assert_eq!(patch["changetype"], "REPLACE");
        assert_eq!(patch["ttl"], 600);
        assert_eq!(patch["records"][0]["content"], "198.51.100.1");
        assert_eq!(patch["records"][0]["disabled"], true);
        assert_eq!(patch["comments"][0]["content"], "keep me");
    }

    #[test]
    fn record_key_json_roundtrip() {
        let key = RecordKey {
            record_type: DnsRecordType::CNAME,
            name: "play.example.com.".to_string(),
            content: "proxy.example.com.".to_string(),
        };
        let encoded = key.encode().unwrap();
        assert_eq!(RecordKey::decode(&encoded).unwrap(), key);
        assert!(RecordKey::decode("not-json").is_err());
        assert!(RecordKey::decode(r#"{"type":"MX","name":"a.","content":"b."}"#).is_err());
    }
}
