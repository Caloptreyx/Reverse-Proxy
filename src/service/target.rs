//! Where a proxy forwards to.
use super::{Ctx, invalid};
use crate::db::Proxy;
use serde::Serialize;
use shared::models::{ByUuid, node::Node, server_allocation::ServerAllocation};
use std::{
    io::ErrorKind,
    time::{Duration, Instant},
};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: i32,
}

#[derive(ToSchema, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTestResult {
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub target: String,
    pub message: String,
}

/// Formats a user-safe upstream reachability result without leaking internal
/// node override IPs or private network addresses.
pub fn format_upstream_test(
    forward_scheme: &str,
    port: u16,
    outcome: Result<u64, Option<ErrorKind>>,
) -> UpstreamTestResult {
    let target = format!("{forward_scheme} (port {port})");
    match outcome {
        Ok(latency_ms) => UpstreamTestResult {
            reachable: true,
            latency_ms: Some(latency_ms),
            target,
            message: format!("Upstream port {port} responded in {latency_ms}ms"),
        },
        Err(None) => UpstreamTestResult {
            reachable: false,
            latency_ms: None,
            target,
            message: format!(
                "Connection to port {port} timed out after 3s — make sure the application inside your server is running and listening on 0.0.0.0:{port}"
            ),
        },
        Err(Some(ErrorKind::ConnectionRefused)) => UpstreamTestResult {
            reachable: false,
            latency_ms: None,
            target,
            message: format!(
                "Connection refused on port {port} — make sure the application inside your server is running and listening on 0.0.0.0:{port}"
            ),
        },
        Err(Some(kind)) => {
            let reason = match kind {
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => "connection reset",
                ErrorKind::HostUnreachable => "host unreachable",
                ErrorKind::NetworkUnreachable => "network unreachable",
                ErrorKind::TimedOut => "timed out",
                _ => "connection failed",
            };
            UpstreamTestResult {
                reachable: false,
                latency_ms: None,
                target,
                message: format!(
                    "Could not reach upstream port {port} ({reason}) — make sure the application inside your server is running and listening on 0.0.0.0:{port}"
                ),
            }
        }
    }
}

/// Tests TCP reachability to a proxy's resolved allocation target with a
/// bounded 3-second timeout.
pub async fn test_upstream(ctx: &Ctx, proxy: &Proxy) -> Result<UpstreamTestResult, anyhow::Error> {
    let Some(allocation_uuid) = proxy.allocation_uuid else {
        return Ok(UpstreamTestResult {
            reachable: false,
            latency_ms: None,
            target: format!("{} (no port)", proxy.forward_scheme),
            message: "This proxy has no port assigned — edit the proxy and choose an allocation first."
                .to_string(),
        });
    };

    let target = resolve(ctx, proxy.server_uuid, allocation_uuid).await?;
    let port = u16::try_from(target.port).map_err(|_| invalid("invalid allocation port"))?;

    let start = Instant::now();
    let connect = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect((target.host.as_str(), port)),
    )
    .await;

    let outcome = match connect {
        Ok(Ok(_stream)) => Ok(start.elapsed().as_millis() as u64),
        Ok(Err(err)) => Err(Some(err.kind())),
        Err(_) => Err(None),
    };

    Ok(format_upstream_test(&proxy.forward_scheme, port, outcome))
}

pub async fn resolve(
    ctx: &Ctx,
    server_uuid: Uuid,
    allocation_uuid: Uuid,
) -> Result<Target, anyhow::Error> {
    let allocation = ServerAllocation::by_uuid(ctx.db(), allocation_uuid)
        .await?
        .ok_or_else(|| invalid("the allocation no longer exists"))?
        .allocation;

    let node_uuid: Uuid = sqlx::query_scalar("SELECT node_uuid FROM servers WHERE uuid = $1")
        .bind(server_uuid)
        .fetch_one(ctx.db().read())
        .await?;

    let node_host = match Node::by_uuid(ctx.db(), node_uuid).await {
        Ok(node) => crate::rules::forward::node_public_host(&node),
        Err(err) => {
            tracing::warn!(node = %node_uuid, "failed to load node: {err:?}");
            None
        }
    };

    let host = crate::rules::forward::resolve_forward_host(
        ctx.settings
            .node_forward_hosts
            .get(&node_uuid)
            .map(String::as_str),
        allocation.ip,
        allocation.ip_alias.as_deref(),
        node_host.as_deref(),
    )?;

    Ok(Target {
        host,
        port: allocation.port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_test_formatting_never_leaks_hosts_and_explains_outcomes() {
        let ok = format_upstream_test("http", 8080, Ok(4));
        assert!(ok.reachable);
        assert_eq!(ok.latency_ms, Some(4));
        assert_eq!(ok.target, "http (port 8080)");
        assert!(ok.message.contains("8080"));
        assert!(ok.message.contains("4ms"));

        let refused = format_upstream_test("http", 8080, Err(Some(ErrorKind::ConnectionRefused)));
        assert!(!refused.reachable);
        assert!(refused.latency_ms.is_none());
        assert!(refused.message.contains("Connection refused"));
        assert!(refused.message.contains("0.0.0.0:8080"));

        let timed_out = format_upstream_test("https", 8443, Err(None));
        assert!(!timed_out.reachable);
        assert_eq!(timed_out.target, "https (port 8443)");
        assert!(timed_out.message.contains("timed out"));

        let unreachable = format_upstream_test("http", 3000, Err(Some(ErrorKind::HostUnreachable)));
        assert!(!unreachable.reachable);
        assert!(unreachable.message.contains("host unreachable"));
    }
}
