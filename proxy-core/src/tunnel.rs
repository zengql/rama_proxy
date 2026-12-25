use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rama::net::address::{Host, HostWithPort};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tracing::{debug, info, warn};

use crate::error::AppError;
use crate::{config::TunnelClientConfig, tls::ClientTlsContext};

const MAGIC: &[u8; 4] = b"RPT1";
const VERSION_LEGACY: u8 = 1;
const VERSION_WITH_CLIENT_ID: u8 = 2;
const VERSION_WITH_TUNNEL_ID: u8 = 3;

const OP_CONNECT: u8 = 0x10;
const OP_UDP_ASSOCIATE: u8 = 0x11;
const OP_PING: u8 = 0x12;
const OP_PONG: u8 = 0x13;
const OP_HEARTBEAT: u8 = 0x14;
const OP_HEARTBEAT_ACK: u8 = 0x15;
const OP_HEARTBEAT_OPEN: u8 = 0x16;
const OP_RESPONSE: u8 = 0x20;
const OP_UDP_PACKET: u8 = 0x30;
const OP_CLOSE: u8 = 0x31;
const MAX_UDP_PAYLOAD: usize = 65535;

const STATUS_OK: u8 = 0x00;
const STATUS_AUTH_FAILED: u8 = 0x01;
const STATUS_BAD_REQUEST: u8 = 0x02;
const STATUS_CONNECT_FAILED: u8 = 0x03;
const STATUS_RESOLVE_FAILED: u8 = 0x04;
const STATUS_CLIENT_ID_REQUIRED: u8 = 0x05;
const MAX_REFILL_BACKOFF: Duration = Duration::from_secs(30);

// Only compare IDs issued by the server. Local log IDs have a different lifetime.
#[derive(Default)]
struct LiveTunnels {
    version: tokio::sync::OnceCell<u8>,
    entries: StdMutex<HashMap<u64, watch::Sender<bool>>>,
}

struct Registration {
    id: u64,
    live: Arc<LiveTunnels>,
    closed: watch::Receiver<bool>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut entries = self.live.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries
            .get(&self.id)
            .is_some_and(|tx| tx.subscribe().same_channel(&self.closed))
        {
            entries.remove(&self.id);
        }
    }
}

impl LiveTunnels {
    fn register(self: &Arc<Self>, id: u64) -> Registration {
        let (tx, closed) = watch::channel(false);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = entries.insert(id, tx) {
            old.send_replace(true);
        }
        Registration {
            id,
            live: self.clone(),
            closed,
        }
    }

    fn reconcile(&self, remote: &[u64], missing: &mut HashSet<u64>, notify: &Notify) -> Vec<u64> {
        let remote: HashSet<_> = remote.iter().copied().collect();
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut absent = HashSet::new();
        let mut ack = Vec::new();
        for (&id, close) in entries.iter() {
            if *close.borrow() {
                continue;
            }
            if remote.contains(&id) {
                ack.push(id);
            } else if missing.contains(&id) {
                close.send_replace(true);
                notify.notify_waiters();
                warn!(id, "closing local tunnel absent from two server snapshots");
            } else {
                absent.insert(id);
            }
        }
        *missing = absent;
        ack
    }
}

#[test]
fn heartbeat_reconciles_only_current_registrations_after_two_misses() {
    let live = Arc::new(LiveTunnels::default());
    let notify = Notify::new();
    let mut missing = HashSet::new();
    let active = live.register(11);
    let lost = live.register(12);
    assert_eq!(live.reconcile(&[11, 13], &mut missing, &notify), [11]);
    assert!(!*lost.closed.borrow());
    live.reconcile(&[11, 12], &mut missing, &notify);
    live.reconcile(&[11], &mut missing, &notify);
    assert!(!*lost.closed.borrow());
    live.reconcile(&[11], &mut missing, &notify);
    assert!(*lost.closed.borrow());
    assert!(!*active.closed.borrow());
    let replacement = live.register(12);
    drop(lost);
    drop(active);
    assert_eq!(live.reconcile(&[11, 12], &mut missing, &notify), [12]);
    assert!(!*replacement.closed.borrow());
}

struct IdleTunnel {
    registration: Option<Registration>,
    tunnel_id: u64,
    stream: TunnelStream,
    // Count time spent suspended on Android when expiring unused reserves.
    created_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelPoolSnapshot {
    pub max_idle_size: usize,
    pub warm_idle_target: usize,
    pub idle: usize,
    pub inspecting_idle: usize,
    pub connecting: usize,
    pub active: usize,
    pub last_traffic_age_secs: Option<u64>,
    pub consecutive_failures: usize,
    pub next_refill_allowed_in_secs: Option<u64>,
    pub created_total: usize,
    pub failed_total: usize,
    pub reaped_stale_total: usize,
    pub last_success_age_secs: Option<u64>,
    pub last_refill_error: Option<String>,
}

struct RefillState {
    consecutive_failures: usize,
    next_allowed_at: Option<Instant>,
    cooldown_logged_for: Option<Instant>,
    created_total: usize,
    failed_total: usize,
    reaped_stale_total: usize,
    last_success_at: Option<Instant>,
    last_refill_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum OnDemandPhase {
    Dormant = 0,
    Active = 1,
    HeartbeatGrace = 2,
}

impl OnDemandPhase {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Active,
            2 => Self::HeartbeatGrace,
            _ => Self::Dormant,
        }
    }
}

#[derive(Clone)]
pub struct TunnelPool {
    live: Arc<LiveTunnels>,
    server_addr: SocketAddr,
    shared_secret: Arc<str>,
    client_id: Arc<str>,
    connect_timeout: Duration,
    idle_tx: mpsc::Sender<IdleTunnel>,
    idle_rx: Arc<Mutex<mpsc::Receiver<IdleTunnel>>>,
    max_idle_size: usize,
    warm_idle_target: usize,
    inspecting_idle: Arc<AtomicUsize>,
    connecting: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
    last_traffic_unix_ms: Arc<AtomicU64>,
    state_notify: Arc<Notify>,
    next_tunnel_id: Arc<AtomicU64>,
    refill_state: Arc<Mutex<RefillState>>,
    tls: Option<ClientTlsContext>,
    pool_idle_timeout: Duration,
    pub(crate) tunnel_idle: Duration,
    heartbeat_idle_grace: Duration,
    heartbeat_interval_secs: Arc<AtomicU64>,
    on_demand_phase: Arc<AtomicU8>,
    phase_lock: Arc<StdMutex<()>>,
    heartbeat_enabled_tx: watch::Sender<bool>,
}

pub trait TunnelIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> TunnelIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type TunnelStream = Box<dyn TunnelIo>;

pub struct TunnelLease {
    registration: Option<Registration>,
    inner: TunnelStream,
    id: u64,
    from_pool: bool,
    activity: Activity,
    track_io: bool,
}

// A pending acquire also keeps the heartbeat alive, including during cancellation.
struct Activity {
    active: Arc<AtomicUsize>,
    last_traffic_unix_ms: Arc<AtomicU64>,
    state_notify: Arc<Notify>,
}

fn unix_now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl TunnelPool {
    pub fn new(
        config: &TunnelClientConfig,
        tls: Option<ClientTlsContext>,
    ) -> Result<Self, AppError> {
        config.validate_timers()?;
        let server_addr = config.server_addr.parse::<SocketAddr>().map_err(|_| {
            AppError::InvalidConfig("client.server_addr must be host:port".to_string())
        })?;
        let (idle_tx, idle_rx) = mpsc::channel(config.pool_size);
        let (heartbeat_enabled_tx, _) = watch::channel(false);
        let pool_idle_timeout = std::env::var("RAMA_PROXY_POOL_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(|secs| Duration::from_secs(secs.max(1)))
            .unwrap_or(Duration::from_secs(config.tunnel_idle_secs));
        let heartbeat_idle_grace = std::env::var("RAMA_PROXY_HEARTBEAT_IDLE_GRACE_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(config.heartbeat_grace_secs));
        let live = Arc::new(LiveTunnels::default());
        if config.heartbeat_interval_secs == 0 {
            let _ = live.version.set(VERSION_WITH_CLIENT_ID);
        }
        Ok(Self {
            live,
            server_addr,
            shared_secret: Arc::<str>::from(config.shared_secret.clone()),
            client_id: Arc::<str>::from(resolve_client_id(&config.client_id)),
            connect_timeout: Duration::from_secs(config.connect_timeout_secs.max(1)),
            idle_tx,
            idle_rx: Arc::new(Mutex::new(idle_rx)),
            max_idle_size: config.pool_size,
            warm_idle_target: compute_warm_idle_target(config.pool_size),
            inspecting_idle: Arc::new(AtomicUsize::new(0)),
            connecting: Arc::new(AtomicUsize::new(0)),
            active: Arc::new(AtomicUsize::new(0)),
            last_traffic_unix_ms: Arc::new(AtomicU64::new(0)),
            state_notify: Arc::new(Notify::new()),
            next_tunnel_id: Arc::new(AtomicU64::new(1)),
            refill_state: Arc::new(Mutex::new(RefillState::default())),
            tls,
            pool_idle_timeout,
            tunnel_idle: Duration::from_secs(config.tunnel_idle_secs),
            heartbeat_idle_grace,
            heartbeat_interval_secs: Arc::new(AtomicU64::new(config.heartbeat_interval_secs)),
            on_demand_phase: Arc::new(AtomicU8::new(OnDemandPhase::Dormant as u8)),
            phase_lock: Arc::new(StdMutex::new(())),
            heartbeat_enabled_tx,
        })
    }

    pub fn is_dormant(&self) -> bool {
        self.phase() == OnDemandPhase::Dormant
    }

    pub fn subscribe_heartbeat_enabled(&self) -> watch::Receiver<bool> {
        self.heartbeat_enabled_tx.subscribe()
    }

    fn phase(&self) -> OnDemandPhase {
        OnDemandPhase::from_u8(self.on_demand_phase.load(Ordering::Acquire))
    }

    fn set_heartbeat_enabled(&self, enabled: bool) {
        self.heartbeat_enabled_tx.send_if_modified(|current| {
            if *current != enabled {
                *current = enabled;
                true
            } else {
                false
            }
        });
    }

    fn wake_on_request(&self) -> Activity {
        let _guard = self
            .phase_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.last_traffic_unix_ms
            .store(unix_now_millis(), Ordering::Relaxed);
        let prev = OnDemandPhase::from_u8(
            self.on_demand_phase
                .swap(OnDemandPhase::Active as u8, Ordering::AcqRel),
        );
        self.set_heartbeat_enabled(true);
        if prev != OnDemandPhase::Active {
            info!(
                previous_phase = ?prev,
                "on-demand request received; waking tunnel pool and heartbeat"
            );
        }
        self.active.fetch_add(1, Ordering::SeqCst);
        self.state_notify.notify_waiters();
        Activity {
            active: self.active.clone(),
            last_traffic_unix_ms: self.last_traffic_unix_ms.clone(),
            state_notify: self.state_notify.clone(),
        }
    }

    fn maintenance_delay(
        &self,
        grace_started: &mut Instant,
        next_check: Option<Duration>,
    ) -> Option<Duration> {
        let _guard = self.phase_lock.lock().unwrap_or_else(|e| e.into_inner());
        let interval = self.heartbeat_interval_secs.load(Ordering::Relaxed);
        let grace = self
            .heartbeat_idle_grace
            .max(Duration::from_secs(interval.saturating_mul(2)));
        match self.phase() {
            OnDemandPhase::Dormant => return None,
            OnDemandPhase::Active => {
                if self.active.load(Ordering::SeqCst) != 0
                    || self.connecting.load(Ordering::SeqCst) != 0
                    || self.idle_len() != 0
                {
                    return next_check;
                }
                *grace_started = Instant::now();
                self.on_demand_phase
                    .store(OnDemandPhase::HeartbeatGrace as u8, Ordering::Release);
                info!(
                    grace_secs = grace.as_secs(),
                    "idle pool timeout reached; closing reserved tunnels and keeping heartbeat for grace period"
                );
                self.state_notify.notify_waiters();
            }
            OnDemandPhase::HeartbeatGrace => {}
        }
        let remaining = grace.saturating_sub(grace_started.elapsed());
        if !remaining.is_zero() {
            return Some(remaining);
        }
        self.on_demand_phase
            .store(OnDemandPhase::Dormant as u8, Ordering::Release);
        self.set_heartbeat_enabled(false);
        info!("heartbeat idle grace elapsed; entering dormant state");
        self.state_notify.notify_waiters();
        None
    }

    pub fn state_notify(&self) -> Arc<Notify> {
        self.state_notify.clone()
    }

    /// Clear backoff on network changes. Only a new request may open a tunnel.
    pub async fn notify_network_available(&self) {
        if self.phase() != OnDemandPhase::Active {
            return;
        }
        {
            let mut refill_state = self.refill_state.lock().await;
            refill_state.consecutive_failures = 0;
            refill_state.next_allowed_at = None;
            refill_state.cooldown_logged_for = None;
        }
        self.state_notify.notify_waiters();
    }

    fn effective_warm_target(&self) -> usize {
        if self.phase() == OnDemandPhase::Active {
            self.warm_idle_target
        } else {
            0
        }
    }

    pub fn spawn_maintainer(&self) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut grace_started = Instant::now();
            loop {
                // Register the waiter before inspecting phase/timestamps so a concurrent
                // request wakeup can never be missed while transitioning or computing sleep.
                let notified = this.state_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let next_check = this.reap_idle_tunnels().await;
                match this.maintenance_delay(&mut grace_started, next_check) {
                    Some(interval) => {
                        tokio::select! {
                            _ = tokio::time::sleep(interval) => {}
                            _ = &mut notified => {}
                        }
                    }
                    None => {
                        notified.await;
                    }
                }
            }
        })
    }

    pub fn idle_len(&self) -> usize {
        self.max_idle_size.saturating_sub(self.idle_tx.capacity())
    }

    pub async fn snapshot(&self) -> TunnelPoolSnapshot {
        let refill_state = self.refill_state.lock().await;
        let now = Instant::now();
        let next_refill_allowed_in_secs = refill_state
            .next_allowed_at
            .and_then(|next_allowed_at| next_allowed_at.checked_duration_since(now))
            .map(|remaining| {
                remaining
                    .as_millis()
                    .saturating_add(999)
                    .saturating_div(1_000) as u64
            });
        let last_traffic_ms = self.last_traffic_unix_ms.load(Ordering::Relaxed);
        let last_traffic_age_secs = (last_traffic_ms > 0)
            .then(|| unix_now_millis().saturating_sub(last_traffic_ms) / 1_000);

        TunnelPoolSnapshot {
            max_idle_size: self.max_idle_size,
            warm_idle_target: self.effective_warm_target(),
            idle: self.idle_len(),
            inspecting_idle: self.inspecting_idle.load(Ordering::Relaxed),
            connecting: self.connecting.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            last_traffic_age_secs,
            consecutive_failures: refill_state.consecutive_failures,
            next_refill_allowed_in_secs,
            created_total: refill_state.created_total,
            failed_total: refill_state.failed_total,
            reaped_stale_total: refill_state.reaped_stale_total,
            last_success_age_secs: refill_state
                .last_success_at
                .map(|last_success_at| last_success_at.elapsed().as_secs()),
            last_refill_error: refill_state.last_refill_error.clone(),
        }
    }

    fn allocate_tunnel_id(&self) -> u64 {
        self.next_tunnel_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn schedule_refill(&self) {
        let now = Instant::now();
        let target = self.effective_warm_target();
        let (idle, inspecting_idle, connecting, missing) = {
            let mut refill_state = self.refill_state.lock().await;
            let idle = self.idle_len();
            let inspecting_idle = self.inspecting_idle.load(Ordering::Relaxed);
            let connecting = self.connecting.load(Ordering::Relaxed);
            let missing = target.saturating_sub(
                idle.saturating_add(inspecting_idle)
                    .saturating_add(connecting),
            );
            if missing == 0 {
                return;
            }
            if let Some(next_allowed_at) = refill_state.next_allowed_at {
                if now < next_allowed_at {
                    if refill_state.cooldown_logged_for != Some(next_allowed_at) {
                        warn!(
                            warm_idle_target = target,
                            max_idle_size = self.max_idle_size,
                            idle,
                            inspecting_idle,
                            connecting,
                            active = self.active.load(Ordering::Relaxed),
                            consecutive_failures = refill_state.consecutive_failures,
                            cooldown_secs =
                                next_allowed_at.saturating_duration_since(now).as_secs(),
                            "warm tunnel pool is backing off after refill failures"
                        );
                        refill_state.cooldown_logged_for = Some(next_allowed_at);
                    }
                    return;
                }
            }

            refill_state.cooldown_logged_for = None;
            self.connecting.fetch_add(missing, Ordering::SeqCst);
            (idle, inspecting_idle, connecting, missing)
        };

        info!(
            warm_idle_target = target,
            max_idle_size = self.max_idle_size,
            idle,
            inspecting_idle,
            connecting,
            active = self.active.load(Ordering::Relaxed),
            refill_batch = missing,
            "warm tunnel pool below target; scheduling refill"
        );
        for _ in 0..missing {
            self.spawn_fill_one();
        }
    }

    fn spawn_fill_one(&self) {
        let tunnel_id = self.allocate_tunnel_id();
        let sender = self.idle_tx.clone();
        let live = self.live.clone();
        let server_addr = self.server_addr;
        let shared_secret = self.shared_secret.clone();
        let client_id = self.client_id.clone();
        let connect_timeout = self.connect_timeout;
        let connecting = self.connecting.clone();
        let state_notify = self.state_notify.clone();
        let refill_state = self.refill_state.clone();
        let tls = self.tls.clone();
        let on_demand_phase = self.on_demand_phase.clone();
        let tls_backend = tls.as_ref().map(|tls| tls.backend).unwrap_or("plain");
        let tls_server_name = tls
            .as_ref()
            .map(|tls| tls.server_name_display.clone())
            .unwrap_or_default();
        let client_auth_configured = tls
            .as_ref()
            .map(|tls| tls.client_auth_configured)
            .unwrap_or(false);
        info!(
            tunnel_id,
            server_addr = %server_addr,
            client_id = %client_id,
            tls_backend,
            tls_server_name,
            client_auth_configured,
            timeout_secs = connect_timeout.as_secs(),
            "starting idle tunnel creation"
        );
        tokio::spawn(async move {
            let result = connect_idle_tunnel(
                server_addr,
                &shared_secret,
                &client_id,
                connect_timeout,
                tls,
                tunnel_id,
                "warm-refill",
                &live,
            )
            .await;
            match result {
                Ok((stream, id)) => {
                    let registration = id.map(|id| live.register(id));
                    reset_refill_backoff(&refill_state).await;
                    if OnDemandPhase::from_u8(on_demand_phase.load(Ordering::Acquire))
                        != OnDemandPhase::Active
                    {
                        connecting.fetch_sub(1, Ordering::SeqCst);
                        drop(stream);
                        debug!(
                            tunnel_id,
                            "discarding late warm-refill tunnel after leaving active phase"
                        );
                    } else if sender
                        .send(IdleTunnel::new(tunnel_id, stream, registration))
                        .await
                        .is_err()
                    {
                        connecting.fetch_sub(1, Ordering::SeqCst);
                        warn!(
                            tunnel_id,
                            "tunnel pool receiver dropped while returning idle tunnel"
                        );
                    } else {
                        connecting.fetch_sub(1, Ordering::SeqCst);
                        info!(tunnel_id, "idle tunnel added to pool");
                    }
                    state_notify.notify_waiters();
                }
                Err(err) => {
                    connecting.fetch_sub(1, Ordering::SeqCst);
                    let (failures, backoff_secs) =
                        register_refill_failure(&refill_state, &err.to_string()).await;
                    state_notify.notify_waiters();
                    warn!(
                        tunnel_id,
                        server_addr = %server_addr,
                        client_id = %client_id,
                        timeout_secs = connect_timeout.as_secs(),
                        tls_backend,
                        tls_server_name,
                        client_auth_configured,
                        consecutive_failures = failures,
                        backoff_secs,
                        error = %err,
                        "failed to create idle tunnel; refill will back off"
                    );
                }
            }
        });
    }

    pub fn acquire_budget(&self) -> Duration {
        self.connect_timeout + Duration::from_secs(1)
    }

    pub(crate) async fn record_stale_tunnel(&self) {
        let mut state = self.refill_state.lock().await;
        state.reaped_stale_total = state.reaped_stale_total.saturating_add(1);
    }

    pub async fn acquire(&self) -> Result<TunnelLease, AppError> {
        let activity = self.wake_on_request();
        loop {
            let next_idle = {
                let mut idle_rx = self.idle_rx.lock().await;
                idle_rx.try_recv().ok()
            };
            let Some(mut idle_tunnel) = next_idle else {
                break;
            };

            if idle_tunnel.is_closed()
                || idle_tunnel.created_at.elapsed().unwrap_or_default() >= self.pool_idle_timeout
            {
                idle_tunnel.close().await;
                continue;
            }
            debug!(
                tunnel_id = idle_tunnel.tunnel_id,
                idle_remaining = self.idle_len(), "reusing pooled tunnel"
            );
            self.schedule_refill().await;
            return Ok(TunnelLease {
                registration: idle_tunnel.registration,
                inner: idle_tunnel.stream,
                id: idle_tunnel.tunnel_id,
                from_pool: true,
                activity,
                track_io: true,
            });
        }

        self.dial_fresh(activity).await
    }

    /// Dials a brand new tunnel, bypassing the idle pool entirely.
    ///
    /// Callers use this as the retry step after a pooled tunnel failed to answer
    /// a CONNECT: on a lossy path a "warm" tunnel can be silently dead while
    /// still looking fresh to the pool, and only a fresh dial recovers.
    pub async fn acquire_fresh(&self) -> Result<TunnelLease, AppError> {
        self.dial_fresh(self.wake_on_request()).await
    }

    async fn dial_fresh(&self, activity: Activity) -> Result<TunnelLease, AppError> {
        self.schedule_refill().await;
        let tunnel_id = self.allocate_tunnel_id();
        info!(
            tunnel_id,
            server_addr = %self.server_addr,
            client_id = %self.client_id,
            "pool is empty; creating fresh tunnel during acquire fallback"
        );
        let (stream, id) = match connect_idle_tunnel(
            self.server_addr,
            &self.shared_secret,
            &self.client_id,
            self.connect_timeout,
            self.tls.clone(),
            tunnel_id,
            "acquire-fallback",
            &self.live,
        )
        .await
        {
            Ok(stream) => {
                reset_refill_backoff(&self.refill_state).await;
                info!(tunnel_id, "fresh acquire fallback tunnel is ready");
                stream
            }
            Err(err) => {
                let (failures, backoff_secs) =
                    register_refill_failure(&self.refill_state, &err.to_string()).await;
                self.state_notify.notify_waiters();
                warn!(
                    tunnel_id,
                    server_addr = %self.server_addr,
                    client_id = %self.client_id,
                    timeout_secs = self.connect_timeout.as_secs(),
                    tls_backend = self.tls.as_ref().map(|tls| tls.backend).unwrap_or("plain"),
                    tls_server_name = self
                        .tls
                        .as_ref()
                        .map(|tls| tls.server_name_display.as_str())
                        .unwrap_or(""),
                    client_auth_configured = self
                        .tls
                        .as_ref()
                        .map(|tls| tls.client_auth_configured)
                        .unwrap_or(false),
                    consecutive_failures = failures,
                    backoff_secs,
                    error = %err,
                    "failed to create fresh tunnel during acquire fallback"
                );
                return Err(err);
            }
        };
        Ok(TunnelLease {
            registration: id.map(|id| self.live.register(id)),
            inner: stream,
            id: tunnel_id,
            from_pool: false,
            activity,
            track_io: true,
        })
    }

    // Only acquire may refill. Wake at the next expiry without probing the network.
    async fn reap_idle_tunnels(&self) -> Option<Duration> {
        let mut next = None;
        let started = Instant::now();
        for _ in 0..self.idle_len() {
            let mut idle = {
                let mut rx = self.idle_rx.lock().await;
                self.inspecting_idle.fetch_add(1, Ordering::SeqCst);
                let Ok(idle) = rx.try_recv() else {
                    self.inspecting_idle.fetch_sub(1, Ordering::SeqCst);
                    break;
                };
                idle
            };
            let age = idle.created_at.elapsed().unwrap_or_default();
            let keep = !idle.is_closed() && age < self.pool_idle_timeout;
            if keep {
                let due = started.elapsed().saturating_add(self.pool_idle_timeout - age);
                next = Some(next.map_or(due, |prev: Duration| prev.min(due)));
                let _ = self.idle_tx.try_send(idle);
            } else {
                info!(tunnel_id = idle.tunnel_id, "expired reserved tunnel");
                idle.close().await;
            }
            self.inspecting_idle.fetch_sub(1, Ordering::SeqCst);
            if !keep {
                self.state_notify.notify_waiters();
            }
        }
        next.map(|due| due.saturating_sub(started.elapsed()))
    }
}

impl IdleTunnel {
    async fn close(&mut self) {
        close_tunnel(&mut self.stream, self.registration.is_some()).await;
    }

    fn is_closed(&self) -> bool {
        self.registration
            .as_ref()
            .is_some_and(|r| *r.closed.borrow())
    }

    fn new(tunnel_id: u64, stream: TunnelStream, registration: Option<Registration>) -> Self {
        Self {
            registration,
            tunnel_id,
            stream,
            created_at: SystemTime::now(),
        }
    }
}

impl Default for RefillState {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            next_allowed_at: None,
            cooldown_logged_for: None,
            created_total: 0,
            failed_total: 0,
            reaped_stale_total: 0,
            last_success_at: None,
            last_refill_error: None,
        }
    }
}

impl TunnelLease {
    pub(crate) fn closed_by_heartbeat(&self) -> impl Future<Output = ()> + use<> {
        let closed = self.registration.as_ref().map(|r| r.closed.clone());
        async move {
            if let Some(mut closed) = closed {
                let _ = closed.wait_for(|v| *v).await;
            } else {
                std::future::pending().await
            }
        }
    }

    pub(crate) fn log_context(&self) -> (u64, &'static str) {
        (self.id, if self.from_pool { "warm" } else { "cold" })
    }

    /// Whether this lease came from the pre-warmed idle pool instead of being
    /// dialed on demand. Callers use it to decide whether a failed CONNECT is
    /// worth retrying on a brand new tunnel.
    pub fn from_pool(&self) -> bool {
        self.from_pool
    }

    // A UDP tunnel also carries PING/PONG. Its relay records only datagrams.
    pub(crate) fn use_udp_framing(&mut self) {
        self.track_io = false;
    }

    pub(crate) fn touch_traffic(&self) {
        self.activity
            .last_traffic_unix_ms
            .store(unix_now_millis(), Ordering::Relaxed);
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.state_notify.notify_waiters();
    }
}

impl AsyncRead for TunnelLease {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if self.track_io && matches!(&poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch_traffic();
        }
        poll
    }
}

impl AsyncWrite for TunnelLease {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if self.track_io && matches!(&poll, Poll::Ready(Ok(n)) if *n > 0) {
            self.touch_traffic();
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

async fn connect_idle_tunnel(
    server_addr: SocketAddr,
    shared_secret: &str,
    client_id: &str,
    connect_timeout: Duration,
    tls: Option<ClientTlsContext>,
    tunnel_id: u64,
    purpose: &'static str,
    live: &LiveTunnels,
) -> Result<(TunnelStream, Option<u64>), AppError> {
    let started = Instant::now();
    loop {
        let remaining = connect_timeout.saturating_sub(started.elapsed());
        let mut stream =
            dial_tunnel(server_addr, remaining, tls.clone(), tunnel_id, purpose).await?;
        let mut probed = false;
        let auth = async {
            // Only one dial negotiates. Other sockets can pipeline the V3 header
            // and credentials once support is known. Never retry an auth failure.
            let &version = live
                .version
                .get_or_try_init(|| async {
                    probed = true;
                    stream.write_all(MAGIC).await?;
                    stream.write_u8(VERSION_WITH_TUNNEL_ID).await?;
                    stream.flush().await?;
                    match stream.read_u8().await? {
                        STATUS_BAD_REQUEST => Ok(VERSION_WITH_CLIENT_ID),
                        STATUS_OK => Ok(VERSION_WITH_TUNNEL_ID),
                        _ => Err(AppError::InvalidConfig("invalid version response".into())),
                    }
                })
                .await?;
            if version == VERSION_WITH_CLIENT_ID {
                if !probed {
                    client_handshake(&mut stream, shared_secret, client_id).await?;
                }
                return Ok(None);
            }
            if !probed {
                stream.write_all(MAGIC).await?;
                stream.write_u8(VERSION_WITH_TUNNEL_ID).await?;
            }
            write_string(&mut stream, shared_secret).await?;
            write_string(&mut stream, client_id).await?;
            stream.flush().await?;
            if !probed && stream.read_u8().await? != STATUS_OK {
                return Err(AppError::InvalidConfig("tunnel version rejected".into()));
            }
            read_auth_status(&mut stream).await?;
            Ok(Some(stream.read_u64().await?))
        };
        let id = tokio::time::timeout(connect_timeout.saturating_sub(started.elapsed()), auth)
            .await
            .map_err(|_| {
                AppError::InvalidConfig("client tunnel auth handshake timed out".into())
            })??;
        if probed && id.is_none() {
            continue;
        }
        info!(tunnel_id, purpose, server = %server_addr, total_ms = started.elapsed().as_millis(), "Rama tunnel ready");
        return Ok((stream, id));
    }
}

async fn dial_tunnel(
    server_addr: SocketAddr,
    connect_timeout: Duration,
    tls: Option<ClientTlsContext>,
    tunnel_id: u64,
    purpose: &'static str,
) -> Result<TunnelStream, AppError> {
    debug!(
        tunnel_id,
        purpose,
        server_addr = %server_addr,
        timeout_secs = connect_timeout.as_secs(),
        "tcp tunnel dial started"
    );
    let started = Instant::now();
    let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(server_addr))
        .await
        .map_err(|_| AppError::InvalidConfig("client tunnel connect timed out".to_string()))
        .and_then(|result| result.map_err(AppError::Io))
        .inspect_err(|err| {
            warn!(tunnel_id, purpose, stage = "tcp", elapsed_ms = started.elapsed().as_millis() as u64, error = %err, "Rama tunnel setup failed");
        })?;
    let tcp_ms = started.elapsed().as_millis() as u64;
    stream.set_nodelay(true)?;
    let tls_started = Instant::now();
    let (stream, tls_ms): (TunnelStream, u64) = match tls {
        Some(tls) => {
            let remaining = connect_timeout.saturating_sub(started.elapsed());
            let result = tokio::time::timeout(
                remaining,
                tls.connector.connect(tls.server_name, stream),
            )
            .await;
            let elapsed_ms = tls_started.elapsed().as_millis() as u64;
            let stream = match result {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    warn!(tunnel_id, purpose, stage = "tls", elapsed_ms, error = %err, "Rama tunnel setup failed");
                    return Err(AppError::Boxed(format!("tls connect failed: {err}")));
                }
                Err(_) => {
                    let err = AppError::InvalidConfig(
                        "client tunnel tls handshake timed out".to_string(),
                    );
                    warn!(tunnel_id, purpose, stage = "tls", elapsed_ms, error = %err, "Rama tunnel setup failed");
                    return Err(err);
                }
            };
            (Box::new(stream), elapsed_ms)
        }
        None => (Box::new(stream), 0),
    };
    debug!(tunnel_id, purpose, tcp_ms, tls_ms, "tunnel transport ready");
    Ok(stream)
}

async fn close_tunnel(stream: &mut TunnelStream, tracked: bool) {
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        if tracked {
            let _ = write_close(stream).await;
        }
        let _ = stream.shutdown().await;
    })
    .await;
}

pub(crate) async fn run_heartbeat(
    pool: &TunnelPool,
    heartbeat_id: u64,
    interval_secs: u64,
    timeout_secs: u64,
    enabled: &mut watch::Receiver<bool>,
) -> Result<(), AppError> {
    let server_addr = pool.server_addr;
    let client_id = pool.client_id.as_ref();
    let (mut stream, control_id) = tokio::select! {
        _ = enabled.wait_for(|active| !*active) => return Ok(()),
        result = connect_idle_tunnel(
            server_addr, &pool.shared_secret, client_id, pool.connect_timeout,
            pool.tls.clone(), heartbeat_id, "heartbeat", &pool.live,
        ) => result?,
    };
    let mut missing = HashSet::new();
    let interval_secs = if control_id.is_some() {
        stream.write_u8(OP_HEARTBEAT_OPEN).await?;
        stream.write_u64(interval_secs).await?;
        stream.flush().await?;
        let effective = tokio::time::timeout(pool.connect_timeout, stream.read_u64())
            .await
            .map_err(|_| {
                AppError::InvalidConfig("heartbeat interval negotiation timed out".into())
            })??;
        pool.heartbeat_interval_secs
            .store(effective, Ordering::Relaxed);
        pool.state_notify.notify_waiters();
        effective
    } else {
        write_heartbeat_open(&mut stream).await?;
        interval_secs
    };
    let read_timeout = Duration::from_secs(interval_secs.saturating_add(timeout_secs.max(1)));
    info!(
        heartbeat_id,
        server_addr = %server_addr,
        client_id,
        read_timeout_secs = read_timeout.as_secs(),
        "heartbeat channel established"
    );
    loop {
        let (opcode, ids) = tokio::select! {
            _ = enabled.wait_for(|active| !*active) => break,
            result = tokio::time::timeout(read_timeout, read_heartbeat(&mut stream)) => {
                result.map_err(|_| AppError::InvalidConfig(format!(
                    "heartbeat read timed out after {} seconds", read_timeout.as_secs()
                )))??
            }
        };
        if opcode != OP_HEARTBEAT {
            return Err(AppError::InvalidConfig(
                "expected heartbeat snapshot".into(),
            ));
        }
        if control_id.is_some() {
            let ack = pool.live.reconcile(&ids, &mut missing, &pool.state_notify);
            write_heartbeat_ack(&mut stream, &ack).await?;
        } else {
            write_heartbeat_ack(&mut stream, &ids).await?;
        }
        debug!(
            heartbeat_id,
            tunnel_count = ids.len(),
            tunnel_ids = ?ids,
            "heartbeat tunnel snapshot received"
        );
    }
    close_tunnel(&mut stream, control_id.is_some()).await;
    Ok(())
}

pub async fn client_handshake<S>(
    stream: &mut S,
    shared_secret: &str,
    client_id: &str,
) -> Result<(), AppError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(MAGIC).await?;
    stream.write_u8(VERSION_WITH_CLIENT_ID).await?;
    write_string(stream, shared_secret).await?;
    write_string(stream, client_id).await?;
    stream.flush().await?;

    read_auth_status(stream).await
}

async fn read_auth_status<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(), AppError> {
    let status = stream.read_u8().await?;
    match status {
        STATUS_OK => Ok(()),
        STATUS_AUTH_FAILED => Err(AppError::InvalidConfig(
            "tunnel authentication rejected by server".to_string(),
        )),
        STATUS_CLIENT_ID_REQUIRED => Err(AppError::InvalidConfig(
            "server requires a non-empty client.client_id; upgrade the client binary and set [client].client_id".to_string(),
        )),
        _ => Err(AppError::InvalidConfig(format!(
            "unexpected tunnel handshake status: {status}"
        ))),
    }
}

pub async fn server_handshake<S>(
    stream: &mut S,
    shared_secret: &str,
    require_client_id: bool,
    connection_id: u64,
) -> Result<(String, bool), AppError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut magic = [0u8; 4];
    stream.read_exact(&mut magic).await?;
    if &magic != MAGIC {
        stream.write_u8(STATUS_BAD_REQUEST).await?;
        return Err(AppError::InvalidConfig("invalid tunnel magic".to_string()));
    }
    let version = stream.read_u8().await?;
    if version == VERSION_WITH_TUNNEL_ID {
        stream.write_u8(STATUS_OK).await?;
        stream.flush().await?;
    } else if version != VERSION_LEGACY && version != VERSION_WITH_CLIENT_ID {
        stream.write_u8(STATUS_BAD_REQUEST).await?;
        return Err(AppError::InvalidConfig(format!(
            "unsupported tunnel version: {version}"
        )));
    }
    let got_secret = read_string(stream).await?;
    if got_secret != shared_secret {
        stream.write_u8(STATUS_AUTH_FAILED).await?;
        return Err(AppError::InvalidConfig(
            "invalid tunnel shared secret".to_string(),
        ));
    }
    let client_id = if version != VERSION_LEGACY {
        read_string(stream).await?
    } else {
        String::new()
    };
    if require_client_id && client_id.trim().is_empty() {
        stream.write_u8(STATUS_CLIENT_ID_REQUIRED).await?;
        stream.flush().await?;
        return Err(AppError::InvalidConfig(
            "client_id is required by server auth policy".to_string(),
        ));
    }
    stream.write_u8(STATUS_OK).await?;
    if version == VERSION_WITH_TUNNEL_ID {
        stream.write_u64(connection_id).await?;
    }
    stream.flush().await?;
    Ok((client_id, version == VERSION_WITH_TUNNEL_ID))
}

pub fn resolve_client_id(configured: &str) -> String {
    let configured = configured.trim();
    if !configured.is_empty() {
        return configured.to_string();
    }

    for key in ["COMPUTERNAME", "HOSTNAME", "USERNAME", "USER"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }

    String::new()
}

pub async fn write_open_connect<W>(writer: &mut W, target: &HostWithPort) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_CONNECT).await?;
    write_host(writer, target).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn write_open_udp<W>(writer: &mut W) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_UDP_ASSOCIATE).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_opcode<R>(reader: &mut R) -> Result<u8, AppError>
where
    R: AsyncRead + Unpin,
{
    Ok(reader.read_u8().await?)
}

pub async fn read_connect_target<R>(reader: &mut R) -> Result<HostWithPort, AppError>
where
    R: AsyncRead + Unpin,
{
    read_host(reader).await
}

pub async fn write_response<W>(writer: &mut W, status: u8, message: &str) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_RESPONSE).await?;
    writer.write_u8(status).await?;
    write_string(writer, message).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_response<R>(reader: &mut R) -> Result<(), AppError>
where
    R: AsyncRead + Unpin,
{
    read_response_message(reader).await.map(|_| ())
}

pub(crate) async fn read_response_message<R>(reader: &mut R) -> Result<String, AppError>
where
    R: AsyncRead + Unpin,
{
    let opcode = reader.read_u8().await?;
    if opcode != OP_RESPONSE {
        return Err(AppError::InvalidConfig(format!(
            "unexpected tunnel opcode while waiting for response: {opcode}"
        )));
    }
    let status = reader.read_u8().await?;
    let message = read_string(reader).await?;
    if status == STATUS_OK {
        Ok(message)
    } else {
        Err(AppError::InvalidConfig(format!(
            "tunnel server rejected request: {message}"
        )))
    }
}

pub async fn write_pong<W>(writer: &mut W) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_PONG).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn write_heartbeat<W>(writer: &mut W, ids: &[u64]) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_HEARTBEAT).await?;
    writer.write_u32(ids.len() as u32).await?;
    for id in ids {
        writer.write_u64(*id).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub async fn write_heartbeat_open<W>(writer: &mut W) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_HEARTBEAT_OPEN).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_heartbeat<R>(reader: &mut R) -> Result<(u8, Vec<u64>), AppError>
where
    R: AsyncRead + Unpin,
{
    let opcode = reader.read_u8().await?;
    if opcode_is_close(opcode) {
        return Ok((opcode, Vec::new()));
    }
    if !opcode_is_heartbeat(opcode) && !opcode_is_heartbeat_ack(opcode) {
        return Err(AppError::InvalidConfig(format!(
            "unexpected heartbeat opcode: {opcode}"
        )));
    }
    let count = reader.read_u32().await?;
    if count > 65535 {
        return Err(AppError::InvalidConfig(
            "heartbeat channel batch is too large".to_string(),
        ));
    }
    let mut ids = Vec::with_capacity(count as usize);
    for _ in 0..count {
        ids.push(reader.read_u64().await?);
    }
    Ok((opcode, ids))
}

pub async fn write_heartbeat_ack<W>(writer: &mut W, ids: &[u64]) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_HEARTBEAT_ACK).await?;
    writer.write_u32(ids.len() as u32).await?;
    for id in ids {
        writer.write_u64(*id).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub async fn write_udp_packet<W>(
    writer: &mut W,
    target: &HostWithPort,
    payload: &[u8],
) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_UDP_PACKET).await?;
    write_host(writer, target).await?;
    writer.write_u32(payload.len() as u32).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_udp_packet<R>(reader: &mut R) -> Result<(HostWithPort, Vec<u8>), AppError>
where
    R: AsyncRead + Unpin,
{
    let target = read_host(reader).await?;
    let len = reader.read_u32().await? as usize;
    if len > MAX_UDP_PAYLOAD {
        return Err(AppError::InvalidConfig(format!(
            "udp payload is too large: {len} bytes, maximum is {MAX_UDP_PAYLOAD}"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok((target, payload))
}

pub async fn write_close<W>(writer: &mut W) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(OP_CLOSE).await?;
    writer.flush().await?;
    Ok(())
}

pub fn status_connect_failed(err: &str) -> (u8, String) {
    (STATUS_CONNECT_FAILED, err.to_string())
}

pub fn status_resolve_failed(err: &str) -> (u8, String) {
    (STATUS_RESOLVE_FAILED, err.to_string())
}

async fn write_host<W>(writer: &mut W, target: &HostWithPort) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    write_string(writer, &target.to_string()).await
}

async fn read_host<R>(reader: &mut R) -> Result<HostWithPort, AppError>
where
    R: AsyncRead + Unpin,
{
    let raw = read_string(reader).await?;
    raw.parse::<HostWithPort>().map_err(|err| {
        AppError::InvalidConfig(format!("invalid host-with-port in tunnel frame: {err}"))
    })
}

async fn write_string<W>(writer: &mut W, value: &str) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = value.as_bytes();
    if bytes.len() > u16::MAX as usize {
        return Err(AppError::InvalidConfig(
            "tunnel string field is too large".to_string(),
        ));
    }
    writer.write_u16(bytes.len() as u16).await?;
    writer.write_all(bytes).await?;
    Ok(())
}

async fn read_string<R>(reader: &mut R) -> Result<String, AppError>
where
    R: AsyncRead + Unpin,
{
    let len = reader.read_u16().await? as usize;
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes).await?;
    String::from_utf8(bytes)
        .map_err(|err| AppError::InvalidConfig(format!("invalid utf8 in tunnel frame: {err}")))
}

pub fn opcode_is_ping(opcode: u8) -> bool {
    opcode == OP_PING
}

pub fn opcode_is_pong(opcode: u8) -> bool {
    opcode == OP_PONG
}

pub fn opcode_is_heartbeat(opcode: u8) -> bool {
    opcode == OP_HEARTBEAT
}

pub fn opcode_is_heartbeat_ack(opcode: u8) -> bool {
    opcode == OP_HEARTBEAT_ACK
}

pub fn opcode_is_heartbeat_open(opcode: u8) -> bool {
    opcode == OP_HEARTBEAT_OPEN
}

pub fn opcode_is_connect(opcode: u8) -> bool {
    opcode == OP_CONNECT
}

pub fn opcode_is_udp(opcode: u8) -> bool {
    opcode == OP_UDP_ASSOCIATE
}

pub fn opcode_is_udp_packet(opcode: u8) -> bool {
    opcode == OP_UDP_PACKET
}

pub fn opcode_is_close(opcode: u8) -> bool {
    opcode == OP_CLOSE
}

pub fn host_to_socket_addr(target: &HostWithPort) -> Option<SocketAddr> {
    match target.host {
        Host::Address(ip) => Some(SocketAddr::new(ip, target.port)),
        Host::Name(_) => None,
    }
}

async fn reset_refill_backoff(refill_state: &Arc<Mutex<RefillState>>) {
    let mut refill_state = refill_state.lock().await;
    refill_state.consecutive_failures = 0;
    refill_state.next_allowed_at = None;
    refill_state.cooldown_logged_for = None;
    refill_state.created_total = refill_state.created_total.saturating_add(1);
    refill_state.last_success_at = Some(Instant::now());
    refill_state.last_refill_error = None;
}

async fn register_refill_failure(
    refill_state: &Arc<Mutex<RefillState>>,
    error: &str,
) -> (usize, u64) {
    let mut refill_state = refill_state.lock().await;
    refill_state.consecutive_failures = refill_state.consecutive_failures.saturating_add(1);
    refill_state.failed_total = refill_state.failed_total.saturating_add(1);
    refill_state.last_refill_error = Some(error.to_string());
    let backoff = compute_refill_backoff(refill_state.consecutive_failures);
    refill_state.next_allowed_at = Some(Instant::now() + backoff);
    refill_state.cooldown_logged_for = None;
    (refill_state.consecutive_failures, backoff.as_secs())
}

fn compute_refill_backoff(consecutive_failures: usize) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5) as u32;
    Duration::from_secs(1u64 << shift).min(MAX_REFILL_BACKOFF)
}

fn compute_warm_idle_target(max_idle_size: usize) -> usize {
    max_idle_size
}
