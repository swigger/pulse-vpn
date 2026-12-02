use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router as AxumRouter};
use pulse_core::config::ClientConfig;
use pulse_core::metrics::{MetricsSnapshot, PulseMetrics};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::connections::{ConnectionInfo, ConnectionTracker};
use crate::dns::DnsEngine;
use crate::outbound::{GroupStatusInfo, OutboundManager, OutboundStatusInfo};
use crate::router::Router;

#[derive(Clone)]
pub struct ApiState {
    pub config_path: Option<PathBuf>,
    pub cfg: Arc<ArcSwap<ClientConfig>>,
    pub router: Arc<ArcSwap<Router>>,
    pub dns: Arc<DnsEngine>,
    pub outbounds: Arc<OutboundManager>,
    pub connections: Arc<ConnectionTracker>,
    pub metrics: Arc<PulseMetrics>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    pub modes: Vec<String>,
    pub active_outbound: String,
    pub outbounds: Vec<OutboundStatusInfo>,
    pub groups: Vec<GroupStatusInfo>,
    pub metrics: MetricsSnapshot,
    pub active_connections: usize,
}

#[derive(Debug, Deserialize)]
pub struct SwitchNodeRequest {
    pub group: Option<String>,
    pub node: String,
}

#[derive(Debug, Serialize)]
pub struct TrafficTick {
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
    pub tcp_up_bytes_per_sec: u64,
    pub tcp_down_bytes_per_sec: u64,
    pub udp_up_bytes_per_sec: u64,
    pub udp_down_bytes_per_sec: u64,
    pub uot_dropped_quic_delta: u64,
    pub uot_dropped_congested_delta: u64,
    pub uot_dropped_disabled_delta: u64,
}

pub fn build_api_router(state: ApiState) -> AxumRouter {
    AxumRouter::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/traffic", get(ws_traffic))
        .route("/api/v1/connections", get(get_connections))
        .route("/api/v1/connections/{id}", delete(delete_connection))
        .route("/api/v1/nodes/switch", post(post_switch_node))
        .route("/api/v1/reload", post(post_reload))
        .with_state(state)
}

async fn get_status(State(st): State<ApiState>) -> Json<StatusResponse> {
    let cfg = st.cfg.load();
    let mut modes = Vec::new();
    if cfg.inbounds.mixed.enable {
        modes.push("Mixed".into());
    }
    if cfg.inbounds.tproxy.enable {
        modes.push("TPROXY".into());
    }
    if cfg.inbounds.tun.enable {
        modes.push("TUN".into());
    }
    let (outbounds, groups, active_outbound) = st.outbounds.list_status();
    let active_connections = st.connections.list().len();

    Json(StatusResponse {
        modes,
        active_outbound,
        outbounds,
        groups,
        metrics: st.metrics.snapshot(),
        active_connections,
    })
}

async fn ws_traffic(ws: WebSocketUpgrade, State(st): State<ApiState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_traffic_ws(socket, st.metrics))
}

async fn handle_traffic_ws(mut socket: WebSocket, metrics: Arc<PulseMetrics>) {
    let mut prev_tcp_tx = metrics.tcp_tx_bytes.load(Ordering::Relaxed);
    let mut prev_tcp_rx = metrics.tcp_rx_bytes.load(Ordering::Relaxed);
    let mut prev_udp_tx = metrics.udp_tx_bytes.load(Ordering::Relaxed);
    let mut prev_udp_rx = metrics.udp_rx_bytes.load(Ordering::Relaxed);
    let mut prev_quic = metrics.uot_dropped_quic.load(Ordering::Relaxed);
    let mut prev_cong = metrics.uot_dropped_congested.load(Ordering::Relaxed);
    let mut prev_dis = metrics.uot_dropped_disabled.load(Ordering::Relaxed);

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.tick().await;
    loop {
        tick.tick().await;
        let tcp_tx = metrics.tcp_tx_bytes.load(Ordering::Relaxed);
        let tcp_rx = metrics.tcp_rx_bytes.load(Ordering::Relaxed);
        let udp_tx = metrics.udp_tx_bytes.load(Ordering::Relaxed);
        let udp_rx = metrics.udp_rx_bytes.load(Ordering::Relaxed);
        let quic = metrics.uot_dropped_quic.load(Ordering::Relaxed);
        let cong = metrics.uot_dropped_congested.load(Ordering::Relaxed);
        let dis = metrics.uot_dropped_disabled.load(Ordering::Relaxed);

        let tcp_up = tcp_tx.saturating_sub(prev_tcp_tx);
        let tcp_down = tcp_rx.saturating_sub(prev_tcp_rx);
        let udp_up = udp_tx.saturating_sub(prev_udp_tx);
        let udp_down = udp_rx.saturating_sub(prev_udp_rx);

        let msg = TrafficTick {
            up_bytes_per_sec: tcp_up + udp_up,
            down_bytes_per_sec: tcp_down + udp_down,
            tcp_up_bytes_per_sec: tcp_up,
            tcp_down_bytes_per_sec: tcp_down,
            udp_up_bytes_per_sec: udp_up,
            udp_down_bytes_per_sec: udp_down,
            uot_dropped_quic_delta: quic.saturating_sub(prev_quic),
            uot_dropped_congested_delta: cong.saturating_sub(prev_cong),
            uot_dropped_disabled_delta: dis.saturating_sub(prev_dis),
        };

        prev_tcp_tx = tcp_tx;
        prev_tcp_rx = tcp_rx;
        prev_udp_tx = udp_tx;
        prev_udp_rx = udp_rx;
        prev_quic = quic;
        prev_cong = cong;
        prev_dis = dis;

        let json = match serde_json::to_string(&msg) {
            Ok(j) => j,
            Err(_) => continue,
        };
        if socket.send(Message::Text(json.into())).await.is_err() {
            break;
        }
    }
}

async fn get_connections(State(st): State<ApiState>) -> Json<Vec<ConnectionInfo>> {
    Json(st.connections.list())
}

async fn delete_connection(
    Path(id): Path<u64>,
    State(st): State<ApiState>,
) -> impl IntoResponse {
    if st.connections.close_by_id(id) {
        (StatusCode::OK, Json(serde_json::json!({ "closed": id })))
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "connection not found" })),
        )
    }
}

async fn post_switch_node(
    State(st): State<ApiState>,
    Json(req): Json<SwitchNodeRequest>,
) -> impl IntoResponse {
    match st
        .outbounds
        .switch_node(req.group.as_deref(), &req.node)
    {
        Ok(switched) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "switched": switched })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn post_reload(State(st): State<ApiState>) -> impl IntoResponse {
    let Some(path) = &st.config_path else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "no config file path attached" })),
        );
    };
    let new_cfg = match ClientConfig::from_file(path) {
        Ok(c) => c,
        Err(e) => {
            warn!("hot reload validation failed: {e}");
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            );
        }
    };

    st.router
        .store(Arc::new(Router::from_config(&new_cfg.routing)));
    st.dns.reload_config(new_cfg.dns.clone());
    if let Err(e) = st.outbounds.reload_from_config(&new_cfg) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        );
    }
    st.cfg.store(Arc::new(new_cfg));
    info!("Hot reloaded fixed_hosts_map, routing rules, and outbounds cleanly");
    (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
}

pub async fn run_control_api(listen: String, state: ApiState) -> Result<()> {
    if listen.is_empty() {
        return Ok(());
    }
    let app = build_api_router(state);

    #[cfg(unix)]
    if let Some(sock_path) = listen.strip_prefix("unix://") {
        let _ = std::fs::remove_file(sock_path);
        let listener = tokio::net::UnixListener::bind(sock_path)?;
        info!("Pulse Control API listening on unix://{sock_path}");
        axum::serve(listener, app).await?;
        return Ok(());
    }

    let listener = TcpListener::bind(&listen).await?;
    info!("Pulse Control API listening on http://{listen}");
    axum::serve(listener, app).await?;
    Ok(())
}
