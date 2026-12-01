use super::{DnsProvider, DnsRecordInput, StoredRecord, http_client};

const BASE: &str = "https://api.cloudflare.com/client/v4";

pub struct CloudflareProvider {
    zone_id: String,
    token: String,
}

impl CloudflareProvider {
    pub fn new(zone_id: &str, token: &str) -> anyhow::Result<Self> {
        let zone_id = zone_id.trim();
        if !is_valid_zone_id(zone_id) {
            return Err(anyhow::anyhow!(
                "cloudflare: zone id must be a 32-character hexadecimal string"
            ));
        }
        Ok(Self {
            zone_id: zone_id.to_string(),
            token: token.to_string(),
        })
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        http_client()
            .request(method, format!("{BASE}{path}"))
            .bearer_auth(&self.token)
    }

    /// Extracts the `errors[].message` list from a failed Cloudflare response.
    async fn response_error(response: reqwest::Response) -> anyhow::Error {
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap_or_default();

        let messages = body["errors"]
            .as_array()
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(|e| e["message"].as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();

        anyhow::anyhow!(
            "cloudflare: {}",
            if messages.is_empty() {
                format!("request failed with status {status}")
            } else {
                messages
            }
        )
    }
}

fn is_valid_zone_id(zone_id: &str) -> bool {
    zone_id.len() == 32 && zone_id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_record_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Request body for `POST /zones/{zone}/dns_records` - not proxied, auto TTL.
pub(crate) fn create_body(record: &DnsRecordInput) -> serde_json::Value {
    serde_json::json!({
        "type": format!("{:?}", record.record_type),
        "name": record.name,
        "content": record.content,
        "ttl": 1,
        "proxied": false,
    })
}

#[async_trait::async_trait]
impl DnsProvider for CloudflareProvider {
    async fn name_in_use(&self, fqdn: &str) -> anyhow::Result<bool> {
        let name = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let response = self
            .request(
                reqwest::Method::GET,
                &format!("/zones/{}/dns_records", self.zone_id),
            )
            .query(&[("name", name.as_str()), ("per_page", "5")])
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(Self::response_error(response).await);
        }

        let body: serde_json::Value = response.json().await?;
        let records = body["result"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("cloudflare: list response missing result"))?;
        Ok(!records.is_empty())
    }

    async fn create_record(&self, record: &DnsRecordInput) -> anyhow::Result<StoredRecord> {
        let response = self
            .request(
                reqwest::Method::POST,
                &format!("/zones/{}/dns_records", self.zone_id),
            )
            .json(&create_body(record))
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(Self::response_error(response).await);
        }

        let body: serde_json::Value = response.json().await?;
        let id = body["result"]["id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("cloudflare: create response missing record id"))?;

        Ok(StoredRecord {
            id: id.to_string(),
            record_type: record.record_type,
        })
    }

    async fn delete_record(&self, id: &str) -> anyhow::Result<()> {
        let id = id.trim();
        if !is_valid_record_id(id) {
            return Err(anyhow::anyhow!("cloudflare: invalid record id `{id}`"));
        }

        let response = self
            .request(
                reqwest::Method::DELETE,
                &format!("/zones/{}/dns_records/{id}", self.zone_id),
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
    use crate::dns::DnsRecordType;

    #[test]
    fn validates_zone_id() {
        assert!(CloudflareProvider::new("0123456789abcdef0123456789abcdef", "tok").is_ok());
        assert!(CloudflareProvider::new("0123456789ABCDEF0123456789ABCDEF", "tok").is_ok());
        for bad in ["", "1234", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "../zones/other"] {
            assert!(CloudflareProvider::new(bad, "tok").is_err(), "{bad}");
        }
    }

    #[test]
    fn create_body_is_unproxied_auto_ttl() {
        let body = create_body(&DnsRecordInput {
            record_type: DnsRecordType::A,
            name: "play.example.com".to_string(),
            content: "203.0.113.10".to_string(),
        });
        assert_eq!(body["type"], "A");
        assert_eq!(body["name"], "play.example.com");
        assert_eq!(body["content"], "203.0.113.10");
        assert_eq!(body["ttl"], 1);
        assert_eq!(body["proxied"], false);
    }
}
