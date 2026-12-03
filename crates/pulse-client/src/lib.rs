pub mod api;
pub mod connections;
pub mod dns;
pub mod inbound_mixed;
pub mod inbound_tproxy;
pub mod inbound_tun;
pub mod outbound;
pub mod router;
pub mod sniff;
pub mod tun_driver;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use pulse_core::config::ClientConfig;
use pulse_core::metrics::PulseMetrics;
use pulse_core::slab::SlabPool;
use tokio::sync::Notify;
use tracing::info;

use crate::api::{run_control_api, ApiState};
use crate::connections::ConnectionTracker;
use crate::dns::DnsEngine;
use crate::inbound_mixed::{run_mixed_inbound, InboundContext};
use crate::inbound_tproxy::run_tproxy_inbound;
use crate::inbound_tun::run_tun_inbound;
use crate::outbound::OutboundManager;
use crate::router::Router;
use crate::tun_driver::TunDriverConfig;

pub struct PulseClient {
    cfg: ClientConfig,
    config_path: Option<PathBuf>,
}

impl PulseClient {
    pub fn new(cfg: ClientConfig, config_path: Option<PathBuf>) -> Result<Self> {
        cfg.validate()?;
        Ok(Self { cfg, config_path })
    }

    pub async fn run(self) -> Result<()> {
        let cfg_swap = Arc::new(ArcSwap::from_pointee(self.cfg.clone()));
        let router = Arc::new(ArcSwap::from_pointee(Router::from_config(
            &self.cfg.routing,
        )));
        let active_udp_supported = Arc::new(AtomicBool::new(true));
        let metrics = Arc::new(PulseMetrics::default());
        metrics.spawn_periodic_logger(15);

        let dns = Arc::new(DnsEngine::new(
            self.cfg.dns.clone(),
            router.clone(),
            self.cfg.general.ipv6,
            self.cfg.general.outbound_fwmark,
            active_udp_supported.clone(),
        )?);

        let slab_pool = SlabPool::new(128, 1024);
        let outbounds = OutboundManager::from_config(
            &self.cfg,
            slab_pool.clone(),
            metrics.clone(),
            dns.clone(),
            active_udp_supported,
        )?;
        let connections = Arc::new(ConnectionTracker::new());

        let inbound_ctx = InboundContext {
            router: router.clone(),
            dns: dns.clone(),
            outbounds: outbounds.clone(),
            connections: connections.clone(),
            slab_pool,
        };

        let shutdown = Arc::new(Notify::new());
        let mut handles = Vec::new();
        let mut tun_handle = None;

        if !self.cfg.general.control_listen.is_empty() {
            let api_state = ApiState {
                config_path: self.config_path.clone(),
                cfg: cfg_swap,
                router,
                dns: dns.clone(),
                outbounds: outbounds.clone(),
                connections,
                metrics,
            };
            let listen = self.cfg.general.control_listen.clone();
            handles.push(tokio::spawn(async move {
                run_control_api(listen, api_state).await
            }));
        }

        if self.cfg.dns.enable {
            let dns_srv = dns.clone();
            let tun_enabled = self.cfg.inbounds.tun.enable;
            let hotspot_share = self.cfg.inbounds.tun.hotspot_share;
            handles.push(tokio::spawn(async move {
                dns_srv.serve(tun_enabled, hotspot_share).await
            }));
        }

        if self.cfg.inbounds.mixed.enable {
            let mixed_cfg = self.cfg.inbounds.mixed.clone();
            let ctx = inbound_ctx.clone();
            handles.push(tokio::spawn(async move {
                run_mixed_inbound(mixed_cfg, ctx).await
            }));
        }

        if self.cfg.inbounds.tproxy.enable {
            let tp_cfg = self.cfg.inbounds.tproxy.clone();
            let ctx = inbound_ctx.clone();
            handles.push(tokio::spawn(async move {
                run_tproxy_inbound(tp_cfg, ctx).await
            }));
        }

        if self.cfg.inbounds.tun.enable {
            let dns_ip = if self.cfg.dns.enable {
                self.cfg
                    .dns
                    .listen
                    .parse::<SocketAddr>()
                    .ok()
                    .and_then(|sa| match sa.ip() {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    })
            } else {
                None
            };
            let driver_cfg = TunDriverConfig {
                tun: self.cfg.inbounds.tun.clone(),
                dns_ip,
                outbound_fwmark: self.cfg.general.outbound_fwmark,
                outbound_interface: self.cfg.general.outbound_interface.clone(),
            };
            let ctx = inbound_ctx.clone();
            let sd = shutdown.clone();
            tun_handle = Some(tokio::spawn(async move {
                run_tun_inbound(driver_cfg, ctx, sd).await
            }));
        }

        info!(
            "Pulse Client started (default_outbound={}, outbounds={})",
            self.cfg.routing.default_outbound,
            self.cfg.outbounds.len()
        );

        let result = match (handles.is_empty(), tun_handle) {
            (true, None) => {
                wait_shutdown_signal().await?;
                Ok(())
            }
            (true, Some(mut th)) => {
                let wait_tun = tokio::select! {
                    _ = wait_shutdown_signal() => {
                        info!("Pulse Client shutting down on signal");
                        shutdown.notify_waiters();
                        true
                    }
                    res = &mut th => {
                        res??;
                        false
                    }
                };
                if wait_tun {
                    let _ = tokio::time::timeout(Duration::from_secs(3), th).await;
                }
                Ok(())
            }
            (false, None) => {
                tokio::select! {
                    _ = wait_shutdown_signal() => {
                        info!("Pulse Client shutting down on signal");
                        Ok(())
                    }
                    res = futures_util::future::select_all(handles) => {
                        let (join_res, _, _) = res;
                        join_res??;
                        Ok(())
                    }
                }
            }
            (false, Some(mut th)) => {
                let (wait_tun, err) = tokio::select! {
                    _ = wait_shutdown_signal() => {
                        info!("Pulse Client shutting down on signal");
                        shutdown.notify_waiters();
                        (true, None)
                    }
                    res = &mut th => {
                        match res {
                            Ok(Ok(())) => (false, None),
                            Ok(Err(e)) => (false, Some(e)),
                            Err(e) => (false, Some(e.into())),
                        }
                    }
                    res = futures_util::future::select_all(handles) => {
                        let (join_res, _, _) = res;
                        shutdown.notify_waiters();
                        let e = match join_res {
                            Ok(Ok(())) => None,
                            Ok(Err(e)) => Some(e),
                            Err(e) => Some(e.into()),
                        };
                        (true, e)
                    }
                };
                if wait_tun {
                    let _ = tokio::time::timeout(Duration::from_secs(3), th).await;
                }
                if let Some(e) = err {
                    return Err(e);
                }
                Ok(())
            }
        };

        result
    }
}

async fn wait_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
