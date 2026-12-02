pub mod native;
pub mod udp_sessions;
pub mod upstream;
pub mod ws;

use std::sync::Arc;

use anyhow::Result;
use pulse_core::config::ServerConfig;
use pulse_core::crypto::Psk;
use pulse_core::metrics::PulseMetrics;
use pulse_core::replay::SaltReplayGuard;
use pulse_core::slab::SlabPool;
use tracing::info;

use crate::udp_sessions::UdpSessionManager;
use crate::upstream::UpstreamDispatcher;

pub struct PulseServer {
    cfg: ServerConfig,
}

impl PulseServer {
    pub fn new(cfg: ServerConfig) -> Result<Self> {
        cfg.validate()?;
        Ok(Self { cfg })
    }

    pub async fn run(self) -> Result<()> {
        let psk = Psk::from_base64(&self.cfg.server.psk)?;
        let salt_guard = Arc::new(SaltReplayGuard::new());
        let upstream = UpstreamDispatcher::from_config(&self.cfg);
        let slab_pool = SlabPool::new(128, 1024);
        let metrics = Arc::new(PulseMetrics::default());
        metrics.spawn_periodic_logger(15);

        let sessions = UdpSessionManager::new(
            psk.clone(),
            self.cfg.server.cipher,
            upstream.clone(),
            self.cfg.server.udp_nat_timeout,
            self.cfg.server.max_udp_mappings_per_session,
            slab_pool,
            metrics.clone(),
        );

        info!(
            "Starting Pulse Server (cipher={}, upstream={}, udp={}, icmp={})",
            self.cfg.server.cipher.as_str(),
            self.cfg.upstream.kind,
            self.cfg.upstream.udp,
            self.cfg.server.icmp_outbound,
        );

        let mut handles = Vec::new();

        if self.cfg.server.native.enable {
            let c1 = self.cfg.clone();
            let p1 = psk.clone();
            let sg1 = salt_guard.clone();
            let up1 = upstream.clone();
            let m1 = metrics.clone();
            handles.push(tokio::spawn(async move {
                native::run_native_tcp(c1, p1, sg1, up1, m1).await
            }));

            let c2 = self.cfg.clone();
            let sess2 = sessions.clone();
            handles.push(tokio::spawn(async move {
                native::run_native_udp(c2, sess2).await
            }));
        }

        if self.cfg.server.ws.enable {
            let c3 = self.cfg.clone();
            let p3 = psk.clone();
            let sg3 = salt_guard.clone();
            let up3 = upstream.clone();
            let sess3 = sessions.clone();
            let m3 = metrics.clone();
            handles.push(tokio::spawn(async move {
                ws::run_ws_inbound(c3, p3, sg3, up3, sess3, m3).await
            }));
        }

        // Wait until any listener exits with error (or Ctrl+C)
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Pulse Server shutting down on Ctrl+C");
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
