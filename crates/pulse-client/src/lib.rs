pub mod api;
pub mod connections;
pub mod dns;
pub mod inbound_mixed;
pub mod inbound_tproxy;
pub mod inbound_tun;
pub mod outbound;
pub mod router;
pub mod sniff;

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use anyhow::Result;
use arc_swap::ArcSwap;
use pulse_core::config::ClientConfig;
use pulse_core::metrics::PulseMetrics;
use pulse_core::slab::SlabPool;
use tracing::info;

use crate::api::{run_control_api, ApiState};
use crate::connections::ConnectionTracker;
use crate::dns::DnsEngine;
use crate::inbound_mixed::{run_mixed_inbound, InboundContext};
use crate::inbound_tproxy::run_tproxy_inbound;
use crate::inbound_tun::run_tun_inbound;
use crate::outbound::OutboundManager;
use crate::router::Router;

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

        let mut handles = Vec::new();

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
            handles.push(tokio::spawn(async move { dns_srv.serve().await }));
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
            let tun_cfg = self.cfg.inbounds.tun.clone();
            let ctx = inbound_ctx.clone();
            handles.push(tokio::spawn(async move {
                run_tun_inbound(tun_cfg, ctx).await
            }));
        }

        info!(
            "Pulse Client started (default_outbound={}, outbounds={})",
            self.cfg.routing.default_outbound,
            self.cfg.outbounds.len()
        );

        if handles.is_empty() {
            tokio::signal::ctrl_c().await?;
            return Ok(());
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Pulse Client shutting down on Ctrl+C");
                Ok(())
            }
            res = futures_util::future::select_all(handles) => {
                let (join_res, _, _) = res;
                join_res??;
                Ok(())
            }
        }
    }
}
