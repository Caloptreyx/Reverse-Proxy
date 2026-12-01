mod bunny;
mod cloudflare;
mod powerdns;

use serde::{Deserialize, Serialize};
use std::{sync::LazyLock, time::Duration};
use utoipa::ToSchema;

/// Shared HTTP client for DNS provider API calls with redirects disabled so
/// provider credentials are never forwarded on HTTP redirects.
pub(crate) fn http_client() -> &'static reqwest::Client {
    static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to build dns http client")
    });
    &CLIENT
}

/// DNS record types used for managed proxy records.
/// (variant names are literal DNS record type names)
#[allow(clippy::upper_case_acronyms)]
#[derive(ToSchema, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DnsRecordType {
    A,
    AAAA,
    CNAME,
}

/// A DNS record to create at a managed domain's provider.
#[derive(Debug, Clone)]
pub struct DnsRecordInput {
    pub record_type: DnsRecordType,
    /// FQDN record name.
    pub name: String,
    pub content: String,
}

/// A record as persisted in `proxies.managed_dns_records` - enough to delete
/// it again.
#[derive(ToSchema, Serialize, Deserialize, Clone, Debug)]
pub struct StoredRecord {
    pub id: String,
    pub record_type: DnsRecordType,
}

#[async_trait::async_trait]
pub trait DnsProvider: Send + Sync {
    /// Whether the zone already has any record (of any type) at `fqdn`.
    async fn name_in_use(&self, fqdn: &str) -> anyhow::Result<bool>;
    async fn create_record(&self, record: &DnsRecordInput) -> anyhow::Result<StoredRecord>;
    /// Deleting a record that no longer exists (404) counts as success.
    async fn delete_record(&self, id: &str) -> anyhow::Result<()>;
}

pub fn build(
    provider: &str,
    zone_id: &str,
    credential: &str,
) -> anyhow::Result<Box<dyn DnsProvider>> {
    match provider {
        "cloudflare" => Ok(Box::new(cloudflare::CloudflareProvider::new(
            zone_id, credential,
        )?)),
        "bunny" => Ok(Box::new(bunny::BunnyProvider::new(zone_id, credential)?)),
        "powerdns" => Ok(Box::new(powerdns::PowerDnsProvider::new(
            zone_id, credential,
        )?)),
        _ => Err(anyhow::anyhow!("unknown dns provider `{provider}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_dispatches_known_providers_and_validates_inputs() {
        assert!(build(
            "cloudflare",
            "0123456789abcdef0123456789abcdef",
            "token"
        )
        .is_ok());
        assert!(build("cloudflare", "../evil", "token").is_err());

        assert!(build("bunny", "12345", "key").is_ok());
        assert!(build("bunny", "abc", "key").is_err());

        assert!(build(
            "powerdns",
            "example.com",
            r#"{"api_url":"http://127.0.0.1:8081","api_key":"secret"}"#
        )
        .is_ok());
        assert!(build("unknown", "example.com", "secret").is_err());
    }
}
