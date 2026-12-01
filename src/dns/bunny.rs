use super::{DnsProvider, DnsRecordInput, DnsRecordType, StoredRecord, http_client};
use tokio::sync::OnceCell;

const BASE: &str = "https://api.bunny.net";

pub struct BunnyProvider {
    zone_id: String,
    key: String,
    zone_domain: OnceCell<String>,
}

impl BunnyProvider {
    pub fn new(zone_id: &str, key: &str) -> anyhow::Result<Self> {
        let zone_id = zone_id.trim();
        if !is_valid_numeric_id(zone_id) {
            return Err(anyhow::anyhow!("bunny: zone id must be numeric"));
        }
        Ok(Self {
            zone_id: zone_id.to_string(),
            key: key.to_string(),
            zone_domain: OnceCell::new(),
        })
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        http_client()
            .request(method, format!("{BASE}{path}"))
            .header("AccessKey", &self.key)
    }

    /// Fetches the zone, including its domain name and every record.
    async fn zone(&self) -> anyhow::Result<serde_json::Value> {
        let response = self
            .request(reqwest::Method::GET, &format!("/dnszone/{}", self.zone_id))
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(Self::response_error(response).await);
        }

        Ok(response.json().await?)
    }

    /// Fetches (and caches) the zone's domain name (for relativizing record names).
    async fn zone_domain(&self) -> anyhow::Result<&str> {
        self.zone_domain
            .get_or_try_init(|| async { parse_zone_domain(&self.zone().await?) })
            .await
            .map(String::as_str)
    }

    /// Extracts the `Message` field from a failed Bunny response.
    async fn response_error(response: reqwest::Response) -> anyhow::Error {
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap_or_default();

        let message = body["Message"].as_str().unwrap_or_default();

        anyhow::anyhow!(
            "bunny: {}",
            if message.is_empty() {
                format!("request failed with status {status}")
            } else {
                message.to_string()
            }
        )
    }
}

fn is_valid_numeric_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit())
}

fn parse_zone_domain(zone: &serde_json::Value) -> anyhow::Result<String> {
    zone["Domain"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("bunny: zone response missing Domain"))
}

/// Whether a `GET /dnszone/{zone}` response has a record of any type named
/// `fqdn`. Bunny lists records with zone-relative names.
pub(crate) fn zone_has_name(zone: &serde_json::Value, fqdn: &str) -> anyhow::Result<bool> {
    let domain = parse_zone_domain(zone)?;
    let name = relative_name(fqdn, &domain);
    let records = zone["Records"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("bunny: zone response missing Records"))?;

    Ok(records.iter().any(|record| {
        record["Name"]
            .as_str()
            .is_some_and(|existing| existing.eq_ignore_ascii_case(&name))
    }))
}

/// Bunny record type ids.
pub(crate) fn record_type_int(record_type: DnsRecordType) -> i64 {
    match record_type {
        DnsRecordType::A => 0,
        DnsRecordType::AAAA => 1,
        DnsRecordType::CNAME => 2,
    }
}

/// Converts an FQDN into a Bunny zone-relative record name. The zone apex is
/// represented by an empty name.
pub(crate) fn relative_name(fqdn: &str, zone_domain: &str) -> String {
    let fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let zone_domain = zone_domain.trim().trim_end_matches('.').to_ascii_lowercase();

    if fqdn == zone_domain {
        return String::new();
    }

    match fqdn.strip_suffix(&format!(".{zone_domain}")) {
        Some(relative) => relative.to_string(),
        None => fqdn,
    }
}

/// Request body for `PUT /dnszone/{zone}/records` - auto TTL is 300.
pub(crate) fn create_body(record: &DnsRecordInput, zone_domain: &str) -> serde_json::Value {
    serde_json::json!({
        "Type": record_type_int(record.record_type),
        "Name": relative_name(&record.name, zone_domain),
        "Value": record.content,
        "Ttl": 300,
    })
}

#[async_trait::async_trait]
impl DnsProvider for BunnyProvider {
    async fn name_in_use(&self, fqdn: &str) -> anyhow::Result<bool> {
        let zone = self.zone().await?;
        if let Ok(domain) = parse_zone_domain(&zone) {
            let _ = self.zone_domain.set(domain);
        }
        zone_has_name(&zone, fqdn)
    }

    async fn create_record(&self, record: &DnsRecordInput) -> anyhow::Result<StoredRecord> {
        let zone_domain = self.zone_domain().await?;

        let response = self
            .request(
                reqwest::Method::PUT,
                &format!("/dnszone/{}/records", self.zone_id),
            )
            .json(&create_body(record, zone_domain))
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(Self::response_error(response).await);
        }

        let body: serde_json::Value = response.json().await?;
        let id = body["Id"]
            .as_i64()
            .ok_or_else(|| anyhow::anyhow!("bunny: create response missing record Id"))?;

        Ok(StoredRecord {
            id: id.to_string(),
            record_type: record.record_type,
        })
    }

    async fn delete_record(&self, id: &str) -> anyhow::Result<()> {
        let id = id.trim();
        if !is_valid_numeric_id(id) {
            return Err(anyhow::anyhow!("bunny: invalid record id `{id}`"));
        }

        let response = self
            .request(
                reqwest::Method::DELETE,
                &format!("/dnszone/{}/records/{id}", self.zone_id),
            )
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND || response.status().is_success() {
            return Ok(());
        }

        Err(Self::response_error(response).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_zone_id() {
        assert!(BunnyProvider::new("123456", "key").is_ok());
        for bad in ["", "abc", "123/../../x", "-5"] {
            assert!(BunnyProvider::new(bad, "key").is_err(), "{bad}");
        }
    }

    #[test]
    fn relative_name_strips_zone_case_insensitively() {
        assert_eq!(relative_name("play.example.com", "example.com"), "play");
        assert_eq!(relative_name("Play.Example.COM.", "Example.Com."), "play");
        assert_eq!(relative_name("EXAMPLE.COM.", "example.com"), "");
        assert_eq!(
            relative_name("Play.Other.Net.", "example.com"),
            "play.other.net"
        );
    }

    #[test]
    fn zone_has_name_matches_any_type_case_insensitively() {
        let zone = serde_json::json!({
            "Domain": "Example.COM",
            "Records": [
                { "Id": 1, "Type": 0, "Name": "status", "Value": "198.51.100.1" },
                { "Id": 2, "Type": 3, "Name": "Node1", "Value": "x" },
                { "Id": 3, "Type": 0, "Name": "", "Value": "198.51.100.2" },
            ],
        });
        assert!(zone_has_name(&zone, "status.example.com").unwrap());
        assert!(zone_has_name(&zone, "node1.EXAMPLE.com.").unwrap());
        assert!(!zone_has_name(&zone, "play.example.com").unwrap());
        let no_records = serde_json::json!({ "Domain": "example.com" });
        assert!(zone_has_name(&no_records, "play.example.com").is_err());
    }

    #[test]
    fn create_body_maps_types() {
        let body = create_body(
            &DnsRecordInput {
                record_type: DnsRecordType::CNAME,
                name: "play.example.com".to_string(),
                content: "npm.example.com".to_string(),
            },
            "Example.COM",
        );
        assert_eq!(body["Type"], 2);
        assert_eq!(body["Name"], "play");
        assert_eq!(body["Value"], "npm.example.com");
        assert_eq!(body["Ttl"], 300);
    }
}
