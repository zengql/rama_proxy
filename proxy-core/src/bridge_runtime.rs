use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use rama::{dns::GlobalDnsResolver, net::address::HostWithPort, tcp::client::tcp_connect};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
};
use tracing::{debug, info, warn};

use crate::{
    config::{BridgeConfigFile, BridgeRuleConfig},
    error::AppError,
    server_runtime::{
        bind_listener, build_outbound_extensions, configure_tcp_stream, is_retryable_accept_error,
        relay::copy_with_idle_timeout,
    },
};

pub async fn run(config: BridgeConfigFile) -> Result<(), AppError> {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    run_with_shutdown(config, shutdown_rx).await
}

pub async fn run_with_shutdown(
    config: BridgeConfigFile,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), AppError> {
    config.validate()?;
    let extensions = build_outbound_extensions(&config.bridge.outbound_ip_mode)?;

    let mut bound_rules = Vec::with_capacity(config.rules.len());
    for (index, rule) in config.rules.iter().enumerate() {
        let bind_ip = IpAddr::from_str(&rule.bind).map_err(|_| {
            AppError::InvalidConfig(format!("rules[{index}].bind must be a valid IP address"))
        })?;
        let listen_addr = SocketAddr::new(bind_ip, rule.port);
        let listener = bind_listener(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let label = if rule.name.trim().is_empty() {
            format!("rule-{index}")
        } else {
            rule.name.clone()
        };
        bound_rules.push((label, local_addr, listener, rule.clone()));
    }

    info!(
        rules = bound_rules.len(),
        outbound_ip_mode = %config.bridge.outbound_ip_mode,
        connect_timeout_secs = config.bridge.connect_timeout_secs,
        tcp_keepalive_secs = config.bridge.tcp_keepalive_secs,
        idle_timeout_secs = config.bridge.idle_timeout_secs,
        max_connections = config.bridge.max_connections,
        "tcp bridge started"
    );
    for (label, local_addr, _, rule) in &bound_rules {
        info!(
            rule = %label,
            bind = %local_addr,
            target = %rule.target,
            "tcp bridge listener ready"
        );
    }

    let limiter = Arc::new(Semaphore::new(config.bridge.max_connections));
    let next_connection_id = Arc::new(AtomicU64::new(1));
    let connect_timeout = Duration::from_secs(config.bridge.connect_timeout_secs.max(1));
    let idle_timeout = (config.bridge.idle_timeout_secs > 0)
        .then(|| Duration::from_secs(config.bridge.idle_timeout_secs));
    let mut listeners = JoinSet::new();

    for (label, local_addr, listener, rule) in bound_rules {
        let mut shutdown = shutdown.clone();
        let extensions = extensions.clone();
        let limiter = limiter.clone();
        let next_connection_id = next_connection_id.clone();
        let keepalive_secs = config.bridge.tcp_keepalive_secs;
        listeners.spawn(async move {
            run_rule_listener(
                label,
                local_addr,
                listener,
                rule,
                extensions,
                keepalive_secs,
                connect_timeout,
                idle_timeout,
                limiter,
                next_connection_id,
                &mut shutdown,
            )
            .await
        });
    }

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                match changed {
                    Ok(()) if !*shutdown.borrow() => continue,
                    _ => break,
                }
            }
            joined = listeners.join_next(), if !listeners.is_empty() => {
                match joined {
                    Some(Ok(Ok(()))) => {}
                    Some(Ok(Err(err))) => {
                        listeners.abort_all();
                        while listeners.join_next().await.is_some() {}
                        return Err(err);
                    }
                    Some(Err(err)) => {
                        listeners.abort_all();
                        while listeners.join_next().await.is_some() {}
                        return Err(AppError::Join(err));
                    }
                    None => break,
                }
            }
        }
    }

    listeners.abort_all();
    while listeners.join_next().await.is_some() {}
    info!("tcp bridge stopped");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_rule_listener(
    label: String,
    local_addr: SocketAddr,
    listener: TcpListener,
    rule: BridgeRuleConfig,
    extensions: rama::extensions::Extensions,
    keepalive_secs: u64,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    limiter: Arc<Semaphore>,
    next_connection_id: Arc<AtomicU64>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), AppError> {
    let mut connections = JoinSet::new();
    let result = loop {
        tokio::select! {
            changed = shutdown.changed() => {
                match changed {
                    Ok(()) if !*shutdown.borrow() => continue,
                    _ => break Ok(()),
                }
            }
            accepted = listener.accept() => {
                let (inbound, peer) = match accepted {
                    Ok(conn) => conn,
                    Err(err) if is_retryable_accept_error(&err) => {
                        warn!(
                            rule = %label,
                            bind = %local_addr,
                            error = %err,
                            raw_os_error = err.raw_os_error(),
                            "bridge accept failed; backing off before retry"
                        );
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    }
                    Err(err) => break Err(AppError::Io(err)),
                };
                let permit = match limiter.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(
                            rule = %label,
                            client = %peer,
                            target = %rule.target,
                            "rejecting bridge connection because max_connections is reached"
                        );
                        drop(inbound);
                        continue;
                    }
                };
                let connection_id = next_connection_id.fetch_add(1, Ordering::Relaxed);
                let label = label.clone();
                let target = rule.target.clone();
                let extensions = extensions.clone();
                connections.spawn(async move {
                    handle_bridge_connection(
                        inbound,
                        peer,
                        label,
                        target,
                        extensions,
                        keepalive_secs,
                        connect_timeout,
                        idle_timeout,
                        connection_id,
                        permit,
                    )
                    .await;
                });
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(err)) = joined {
                    warn!(rule = %label, error = %err, "bridge connection task failed");
                }
            }
        }
    };

    connections.abort_all();
    while connections.join_next().await.is_some() {}
    result
}

#[allow(clippy::too_many_arguments)]
async fn handle_bridge_connection(
    mut inbound: TcpStream,
    peer: SocketAddr,
    label: String,
    target: HostWithPort,
    extensions: rama::extensions::Extensions,
    keepalive_secs: u64,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    connection_id: u64,
    _permit: OwnedSemaphorePermit,
) {
    configure_tcp_stream(&inbound, keepalive_secs, connection_id, peer);
    let started = Instant::now();
    let connect_result = tokio::time::timeout(
        connect_timeout,
        tcp_connect(&extensions, target.clone(), GlobalDnsResolver::new(), ()),
    )
    .await;
    let dial_ms = started.elapsed().as_millis() as u64;

    let (mut outbound, upstream_addr) = match connect_result {
        Ok(Ok((conn, addr))) => (conn.stream, addr),
        Ok(Err(err)) => {
            warn!(
                connection_id,
                rule = %label,
                client = %peer,
                target = %target,
                dial_ms,
                error = %err,
                "bridge target connect failed"
            );
            return;
        }
        Err(_) => {
            warn!(
                connection_id,
                rule = %label,
                client = %peer,
                target = %target,
                dial_ms,
                timeout_secs = connect_timeout.as_secs(),
                "bridge target connect timed out"
            );
            return;
        }
    };

    configure_tcp_stream(&outbound, keepalive_secs, connection_id, upstream_addr);
    debug!(
        connection_id,
        rule = %label,
        client = %peer,
        target = %target,
        upstream = %upstream_addr,
        dial_ms,
        "bridge tunnel connected"
    );

    let relay_result = match idle_timeout {
        Some(timeout) => copy_with_idle_timeout(&mut inbound, &mut outbound, timeout).await,
        None => copy_bidirectional(&mut inbound, &mut outbound)
            .await
            .map(Some),
    };

    match relay_result {
        Ok(Some((up_bytes, down_bytes))) => {
            debug!(
                connection_id,
                rule = %label,
                client = %peer,
                target = %target,
                upstream = %upstream_addr,
                up_bytes,
                down_bytes,
                "bridge relay finished"
            );
        }
        Ok(None) => {
            debug!(
                connection_id,
                rule = %label,
                client = %peer,
                target = %target,
                upstream = %upstream_addr,
                idle_timeout_secs = idle_timeout.map_or(0, |d| d.as_secs()),
                "bridge relay idle timeout reached"
            );
        }
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            debug!(
                connection_id,
                rule = %label,
                client = %peer,
                target = %target,
                upstream = %upstream_addr,
                error = %err,
                "bridge relay closed by peer"
            );
        }
        Err(err) => {
            warn!(
                connection_id,
                rule = %label,
                client = %peer,
                target = %target,
                upstream = %upstream_addr,
                error = %err,
                "bridge relay failed"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn unused_port() -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        listener.local_addr().expect("addr").port()
    }

    #[test]
    fn default_bridge_config_template_is_valid() {
        let dir = std::env::temp_dir().join(format!(
            "rama-proxy-bridge-cfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("bridge.toml");
        BridgeConfigFile::write_default_to_path(&path, false).expect("write default");
        let parsed = BridgeConfigFile::from_path(&path).expect("parse default");
        parsed.validate().expect("default template must validate");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridge_config_validation_rejects_empty_duplicate_and_zero_values() {
        let empty = BridgeConfigFile::default();
        assert!(empty.validate().is_err(), "empty rules must fail");

        let mut dup = BridgeConfigFile::default();
        let target: HostWithPort = "127.0.0.1:29090".parse().unwrap();
        dup.rules = vec![
            BridgeRuleConfig {
                name: "a".to_string(),
                bind: "127.0.0.1".to_string(),
                port: 19090,
                target: target.clone(),
            },
            BridgeRuleConfig {
                name: "b".to_string(),
                bind: "127.0.0.1".to_string(),
                port: 19090,
                target: target.clone(),
            },
        ];
        assert!(dup.validate().is_err(), "duplicate bind must fail");

        let mut zero_max = BridgeConfigFile::default();
        zero_max.bridge.max_connections = 0;
        zero_max.rules = vec![BridgeRuleConfig {
            name: "a".to_string(),
            bind: "127.0.0.1".to_string(),
            port: 19090,
            target,
        }];
        assert!(zero_max.validate().is_err(), "max_connections=0 must fail");
    }

    #[tokio::test]
    async fn bridge_forwards_bidirectional_tcp_and_half_close() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut req = Vec::new();
            sock.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"hello bridge");
            sock.write_all(b"world from b").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let bridge_port = unused_port();
        let mut config = BridgeConfigFile::default();
        config.rules = vec![BridgeRuleConfig {
            name: "test-forward".to_string(),
            bind: "127.0.0.1".to_string(),
            port: bridge_port,
            target: origin_addr.to_string().parse().unwrap(),
        }];

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let bridge_task = tokio::spawn(run_with_shutdown(config, shutdown_rx));

        let bridge_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bridge_port);
        let mut client = loop {
            match TcpStream::connect(bridge_addr).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };

        client.write_all(b"hello bridge").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"world from b");

        origin_task.await.unwrap();
        let _ = shutdown_tx.send(true);
        bridge_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn bridge_idle_timeout_closes_silent_connection() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let _origin_task = tokio::spawn(async move {
            let (_sock, _) = origin.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let bridge_port = unused_port();
        let mut config = BridgeConfigFile::default();
        config.bridge.idle_timeout_secs = 1;
        config.rules = vec![BridgeRuleConfig {
            name: "idle-test".to_string(),
            bind: "127.0.0.1".to_string(),
            port: bridge_port,
            target: origin_addr.to_string().parse().unwrap(),
        }];

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let bridge_task = tokio::spawn(run_with_shutdown(config, shutdown_rx));

        let bridge_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bridge_port);
        let mut client = loop {
            match TcpStream::connect(bridge_addr).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };

        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(4), client.read(&mut buf))
            .await
            .expect("idle connection must close")
            .unwrap();
        assert_eq!(n, 0);

        let _ = shutdown_tx.send(true);
        bridge_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn bridge_enforces_max_connections_limit() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let _origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let _ = sock.write_all(b"hold").await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let bridge_port = unused_port();
        let mut config = BridgeConfigFile::default();
        config.bridge.max_connections = 1;
        config.rules = vec![BridgeRuleConfig {
            name: "limit-test".to_string(),
            bind: "127.0.0.1".to_string(),
            port: bridge_port,
            target: origin_addr.to_string().parse().unwrap(),
        }];

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let bridge_task = tokio::spawn(run_with_shutdown(config, shutdown_rx));

        let bridge_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bridge_port);
        let mut first = loop {
            match TcpStream::connect(bridge_addr).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        let mut first_buf = [0u8; 4];
        first.read_exact(&mut first_buf).await.unwrap();
        assert_eq!(&first_buf, b"hold");

        let mut second = TcpStream::connect(bridge_addr).await.unwrap();
        let mut buf = [0u8; 4];
        let second_read = tokio::time::timeout(Duration::from_secs(2), second.read(&mut buf))
            .await
            .expect("second connection must be closed when limit is reached");
        assert!(matches!(second_read, Ok(0) | Err(_)));

        let _ = shutdown_tx.send(true);
        bridge_task.await.unwrap().unwrap();
    }
}