//! The qsh server: accept QUIC connections, authenticate them against the
//! authorisation store and run one process per session stream.

mod admission;
pub(crate) mod diagnostics;

use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use nix::poll::{PollFd, PollFlags, PollTimeout};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use admission::{SessionBudget, SessionLease};
use diagnostics::Diagnostics;

use crate::cgroup::SessionCgroup;
use crate::child::{self, ChildIo, Spawned};
use crate::config::{AuthEntry, AuthStore, ServerConfig, ServerPaths};
use crate::crypto::{self, AuthorizedClientVerifier, Fingerprint};
use crate::net::transport_config;
use crate::proto::{
    read_frame, read_request, signal_number, write_frame, ExitStatus, Frame, PtySize, Request,
    CHUNK, MAX_ARGS, MAX_ENV, MAX_NAME_BYTES, MAX_REQUEST, MAX_VALUE_BYTES, PROTOCOL_VERSION,
    RESET_ABANDONED,
};
use crate::pty;

/// How long a PTY must be quiet, once its leader has exited, to count as
/// drained.
///
/// A pipe ends when its last writer closes it, so that case needs no deadline.
/// A PTY master has no such guarantee: a job backgrounded from an interactive
/// shell keeps the slave open after the shell exits, and without a bound the
/// session would never finish. A gap rather than "nothing readable right now",
/// because the kernel moves terminal output to the master side from a worker:
/// right after a read, the rest of a backlog can be in flight and not yet
/// readable. Output after the gap is a background job's, and the job outlives
/// the session anyway, so `exit` returns at once.
const PTY_QUIET: Duration = Duration::from_millis(100);

/// The most a PTY's drain may take once its leader has exited.
///
/// Reached only by a client that is not reading, or a job that never leaves the
/// terminal quiet for [`PTY_QUIET`]; the session then ends with whatever was
/// delivered. Output left over fails the session only once nothing else has
/// the terminal open; see [`drain_terminal`].
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// How long to wait for the job to die before escalating to the next signal.
const TERMINATE_GRACE: Duration = Duration::from_secs(2);

/// How long to wait for the peer to acknowledge the final frames.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// `Ctrl-D`: what a terminal's line discipline turns into end of file.
const EOT: u8 = 0x04;

/// Shortest gap between two reloads of the authorisation store.
const RELOAD_INTERVAL: Duration = Duration::from_secs(1);

/// Connections being served at once. Reached only under attack: a legitimate
/// deployment has a handful.
const MAX_CONNECTIONS: usize = 256;

/// Established connections one client key may keep at once. This leaves room
/// for other authorized keys even when a client opens idle connections.
const MAX_CONNECTIONS_PER_KEY: usize = 32;

/// A program path longer than this cannot be executed on the supported Unix
/// hosts. This also bounds what a live session retains for policy rechecks.
const MAX_PROGRAM_LEN: usize = 4096;

/// Handshakes in flight at once.
///
/// Deliberately a separate, smaller budget: sharing one pool with established
/// sessions would let a stream of half-open connections — none of which can
/// authenticate — hold every slot for the length of the handshake deadline and
/// lock out the people with keys.
const MAX_HANDSHAKES: usize = 32;

/// Handshakes in flight from any single source: an IPv4 address or an IPv6
/// /64 ([`handshake_source`]).
///
/// The global budget alone is not fairness: one reachable source can hold all
/// of it for the length of the handshake deadline, over and over, and no new
/// client gets in — even though established sessions are unaffected. Capping
/// each source leaves room for at least `MAX_HANDSHAKES / MAX_HANDSHAKES_PER_SOURCE`
/// distinct clients to be starting at once.
const MAX_HANDSHAKES_PER_SOURCE: usize = 4;

/// How long an accepted connection may take to finish its handshake. The idle
/// timeout is far too generous for this — it would let half-open attempts hold
/// admission slots for a minute each.
pub(crate) const HANDSHAKE_GRACE: Duration = Duration::from_secs(5);

/// How long an opened session stream may take to say what it wants.
const FIRST_FRAME_GRACE: Duration = Duration::from_secs(10);

/// Eight 64 KiB chunks buffer a short burst without letting slow readers hold
/// four MiB per session. Backpressure continues through the child's pipes.
const OUTPUT_QUEUE_FRAMES: usize = 8;

/// Run the server until `shutdown` completes. SIGHUP is logged and otherwise
/// ignored.
///
/// # Errors
/// Fails if SIGHUP cannot be handled, the host identity is missing, the
/// authorisation store cannot be read, the TLS configuration is invalid, or the
/// socket cannot be bound.
pub async fn serve(
    paths: &ServerPaths,
    cfg: &ServerConfig,
    listen_override: Option<SocketAddr>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    // First: until it is handled, SIGHUP's default action ends the server.
    let hangups = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("handling SIGHUP")?;
    let identity = crypto::load_identity(&paths.cert(), &paths.key()).with_context(|| {
        format!(
            "loading the server identity from {} (run `qsh-server keygen` first)",
            paths.dir.display()
        )
    })?;

    let mut warnings = Vec::new();
    let store = Arc::new(RwLock::new(AuthStore::load_with_warnings(
        &paths.authorized(),
        |warning| warnings.push(warning),
    )?));
    for warning in &warnings {
        eprintln!("{warning}");
    }
    if crate::sync::read(&store).is_empty() {
        eprintln!(
            "qsh-server: warning: no authorized clients in {} — every connection will be refused",
            paths.authorized().display()
        );
    }

    let addr = match listen_override {
        Some(a) => a,
        None => cfg.listen_addr()?,
    };
    let endpoint = open_endpoint(addr, server_config(&identity, cfg, Arc::clone(&store))?)?;
    let listening = endpoint.local_addr()?;

    if let Some(warning) = shared_port_warning(listening.port(), unprivileged_port_start()) {
        eprintln!("{warning}");
    }
    eprintln!(
        "qsh-server: listening on {listening} ({} authorized client(s))",
        crate::sync::read(&store).entries().count()
    );

    let diagnostics = Diagnostics::stderr().context("starting the diagnostic writer")?;
    let counters = Arc::new(AdmissionCounters::default());
    let refresher = spawn_store_refresher(
        Arc::clone(&store),
        paths.authorized(),
        warnings,
        Arc::clone(&counters),
        diagnostics.clone(),
    );

    // Everything below runs before any client has authenticated, so all of it
    // has to be bounded.
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES));
    let per_source = Arc::new(PerSourceHandshakes::default());
    let per_key = Arc::new(PerKeyConnections::default());
    let sessions = SessionBudget::new();

    let shutdown = ignoring_hangups(shutdown, hangups, &diagnostics);
    tokio::pin!(shutdown);
    loop {
        let incoming = tokio::select! {
            incoming = endpoint.accept() => incoming,
            () = &mut shutdown => {
                shut_down(&endpoint, &diagnostics).await;
                break;
            }
        };
        let Some(incoming) = incoming else {
            break;
        };
        // Make the peer prove it can receive at its claimed address before we
        // spend anything on it. Without this, a spoofed-source flood would
        // reach the work below on every packet.
        if !incoming.remote_address_validated() {
            incoming.retry().ok();
            continue;
        }

        // Over any of the limits: drop it silently. Refusing would send a
        // packet per attempt, which is a reflection lever of its own.
        let (Ok(permit), Ok(handshake_permit), Some(source_slot)) = (
            Arc::clone(&connections).try_acquire_owned(),
            Arc::clone(&handshakes).try_acquire_owned(),
            per_source.try_acquire(incoming.remote_address().ip()),
        ) else {
            counters
                .rejected
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            incoming.ignore();
            continue;
        };

        let store = Arc::clone(&store);
        let counters = Arc::clone(&counters);
        let per_key = Arc::clone(&per_key);
        let sessions = Arc::clone(&sessions);
        let diagnostics = diagnostics.clone();
        tokio::spawn(async move {
            // Connection and key permits cover teardown of all its sessions.
            let _permit = permit;
            let outcome = handle_connection(
                incoming,
                store,
                per_key,
                sessions,
                &diagnostics,
                (handshake_permit, source_slot),
            )
            .await;
            record_connection_outcome(&counters, &diagnostics, outcome);
        });
    }
    refresher.abort();
    Ok(())
}

/// Wait for `shutdown`, logging every SIGHUP meanwhile, including one that
/// arrived during startup. There is nothing to reload, and the signal's default
/// action would end the server without a word to its clients.
async fn ignoring_hangups(
    shutdown: impl Future<Output = ()>,
    mut hangups: tokio::signal::unix::Signal,
    diagnostics: &Diagnostics,
) {
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => return,
            Some(()) = hangups.recv() => diagnostics.record(|| {
                "qsh-server: ignoring SIGHUP: there is nothing to reload; authorized/ is \
                 re-read every second, and other settings take effect on restart"
                    .into()
            }),
        }
    }
}

/// Close every connection, then log the shutdown. Without a `CONNECTION_CLOSE`
/// clients wait on a dead session until their idle timeout, and the next
/// process's stateless resets cannot reach them either.
///
/// The line goes through the queue and gets the same bounded wait as the
/// closes: a blocked log sink must hold up neither.
async fn shut_down(endpoint: &quinn::Endpoint, diagnostics: &Diagnostics) {
    endpoint.close(0u32.into(), b"server shutting down");
    diagnostics.record(|| "qsh-server: shutting down".into());
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
        tokio::join!(endpoint.wait_idle(), diagnostics.flush())
    })
    .await;
}

fn server_config(
    identity: &crypto::Identity,
    cfg: &ServerConfig,
    store: Arc<RwLock<AuthStore>>,
) -> Result<quinn::ServerConfig> {
    let verifier = AuthorizedClientVerifier::new(Arc::new(move |fp: &Fingerprint| {
        crate::sync::read(&store).lookup(fp).is_some()
    }));
    let provider = Arc::new(crate::crypto::provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configuring TLS 1.3")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key())
        .context("installing the server certificate")?;
    tls.alpn_protocols = vec![crate::proto::ALPN.to_vec()];

    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(crate::crypto::quic_server_config(tls)?));
    config.transport_config(Arc::new(transport_config(
        Duration::from_secs(cfg.idle_timeout_secs),
        Duration::from_secs(cfg.keepalive_secs),
    )?));
    Ok(config)
}

fn record_connection_outcome(
    counters: &AdmissionCounters,
    diagnostics: &Diagnostics,
    outcome: Result<Authenticated>,
) {
    match outcome {
        // Only reachable once a client has authenticated; anyone can provoke
        // pre-authentication failures, so count those instead of logging each.
        Err(e) => diagnostics.emit(|| format!("qsh-server: {}", bounded_diagnostic(&e))),
        Ok(Authenticated::No) => {
            counters
                .unauthenticated
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(Authenticated::OverLimit) => {
            counters
                .rejected
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(Authenticated::Yes) => {}
    }
}

/// Open the QUIC endpoint on `addr`.
fn open_endpoint(addr: SocketAddr, config: quinn::ServerConfig) -> Result<quinn::Endpoint> {
    bind_listener(addr)
        .and_then(|socket| {
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(config),
                socket,
                Arc::new(quinn::TokioRuntime),
            )
        })
        .map_err(|error| {
            let unprivileged = error.kind() == std::io::ErrorKind::PermissionDenied
                && (1..1024).contains(&addr.port());
            let error = anyhow::Error::new(error).context(format!("binding UDP {addr}"));
            if unprivileged {
                error.context(
                    "ports below 1024 need root: give `listen` or `--listen` a port from 1024 up",
                )
            } else {
                error
            }
        })
}

/// Bind the listening socket.
///
/// `[::]` means every address the host has, of both families: one socket that
/// takes IPv4 as well, whatever the `bindv6only` sysctl says. Left to that
/// sysctl, or bound to `0.0.0.0` alone, the other family's side of the port
/// would stay free for someone else to take, and the qsh client tries IPv6
/// first. A kernel without IPv6 has only IPv4 addresses, and there the same
/// setting binds `0.0.0.0`: nobody can take an IPv6 port that does not exist.
fn bind_listener(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    if !matches!(addr.ip(), std::net::IpAddr::V6(ip) if ip.is_unspecified()) {
        return std::net::UdpSocket::bind(addr);
    }
    let socket = match socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) {
        Ok(socket) => socket,
        Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            return std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, addr.port()));
        }
        Err(error) => return Err(error),
    };
    socket.set_only_v6(false)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// The lowest port that takes no privilege to bind in this network namespace:
/// `net.ipv4.ip_unprivileged_port_start`, which covers IPv6 as well. 1024
/// unless someone changed it, and on a kernel too old to have the setting.
/// Docker changes it, to 0, in every container with a network namespace of its
/// own.
fn unprivileged_port_start() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(1024)
}

/// What to say at start when the listening port is not root's alone.
///
/// Another account on the host must not be able to answer clients in the
/// server's place (threat model, actor 4). That rests on the kernel refusing
/// the port to everyone but root, which it does below `unprivileged_from` and
/// nowhere else. The server cannot fix that from inside, only say so.
fn shared_port_warning(port: u16, unprivileged_from: u16) -> Option<String> {
    (port >= unprivileged_from).then(|| {
        format!(
            "qsh-server: warning: port {port} is not reserved for root here \
             (net.ipv4.ip_unprivileged_port_start is {unprivileged_from}): any local account \
             can bind it while the server is down, and a client connecting for the first time \
             cannot tell"
        )
    })
}

/// The peer's address as people write it. An IPv4 client of the dual-stack
/// listener arrives as `::ffff:a.b.c.d`; logs and messages name `a.b.c.d`.
fn peer_address(conn: &quinn::Connection) -> SocketAddr {
    let address = conn.remote_address();
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// Counts handshakes in flight per source ([`handshake_source`]).
///
/// Deliberately not a rate limiter: nothing is remembered once an attempt
/// finishes, so there is no table to grow and nothing to expire. It only stops
/// one source from occupying the whole handshake budget at any instant.
#[derive(Debug, Default)]
struct PerSourceHandshakes {
    in_flight: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
}

/// Releases the slot when the handshake finishes, however it finishes.
struct SourceSlot {
    limiter: Arc<PerSourceHandshakes>,
    source: std::net::IpAddr,
}

/// What the handshake cap counts as one source: an IPv4 address, or an IPv6
/// /64.
///
/// A /64 is the smallest network an IPv6 host is normally given, and the host
/// may use any address in it. Counted by full address, one machine would be
/// as many sources as it liked, and eight of its addresses would fill the
/// whole handshake budget.
///
/// An IPv4 client reaching a dual-stack socket arrives as `::ffff:a.b.c.d`.
/// It is counted as its IPv4 address: all of those share one /64.
fn handshake_source(address: std::net::IpAddr) -> std::net::IpAddr {
    match address.to_canonical() {
        std::net::IpAddr::V6(address) => {
            let network = address.to_bits() & !u128::from(u64::MAX);
            std::net::IpAddr::V6(std::net::Ipv6Addr::from_bits(network))
        }
        v4 @ std::net::IpAddr::V4(_) => v4,
    }
}

impl PerSourceHandshakes {
    fn try_acquire(self: &Arc<Self>, address: std::net::IpAddr) -> Option<SourceSlot> {
        let source = handshake_source(address);
        let mut in_flight = crate::sync::mutex(&self.in_flight);
        let count = in_flight.entry(source).or_insert(0);
        if *count >= MAX_HANDSHAKES_PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(SourceSlot {
            limiter: Arc::clone(self),
            source,
        })
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut in_flight = crate::sync::mutex(&self.limiter.in_flight);
        if let Some(count) = in_flight.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                in_flight.remove(&self.source);
            }
        }
    }
}

/// Established connection slots are counted by proved client key, not IP.
#[derive(Debug, Default)]
struct PerKeyConnections {
    established: std::sync::Mutex<std::collections::HashMap<Fingerprint, usize>>,
}

struct KeySlot {
    limiter: Arc<PerKeyConnections>,
    fingerprint: Fingerprint,
}

impl PerKeyConnections {
    fn try_acquire(self: &Arc<Self>, fingerprint: Fingerprint) -> Option<KeySlot> {
        let mut established = crate::sync::mutex(&self.established);
        let count = established.entry(fingerprint).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_KEY {
            return None;
        }
        *count += 1;
        Some(KeySlot {
            limiter: Arc::clone(self),
            fingerprint,
        })
    }
}

impl Drop for KeySlot {
    fn drop(&mut self) {
        let mut established = crate::sync::mutex(&self.limiter.established);
        if let Some(count) = established.get_mut(&self.fingerprint) {
            *count -= 1;
            if *count == 0 {
                established.remove(&self.fingerprint);
            }
        }
    }
}

#[derive(Default)]
struct AdmissionCounters {
    rejected: std::sync::atomic::AtomicU64,
    unauthenticated: std::sync::atomic::AtomicU64,
}

impl AdmissionCounters {
    /// Batch reports independently of incoming traffic, including after a flood stops.
    fn report(&self, diagnostics: &Diagnostics) {
        use std::sync::atomic::Ordering;

        let rejected = self.rejected.swap(0, Ordering::Relaxed);
        if rejected > 0 {
            diagnostics.record(|| {
                format!("qsh-server: refused {rejected} connection(s) over the concurrency limit")
            });
        }
        let failed = self.unauthenticated.swap(0, Ordering::Relaxed);
        if failed > 0 {
            diagnostics
                .record(|| format!("qsh-server: {failed} connection(s) failed to authenticate"));
        }
    }
}

struct ReloadDiagnostics {
    warnings: Vec<String>,
    failure: Option<String>,
}

impl ReloadDiagnostics {
    fn reload(&mut self, store: &RwLock<AuthStore>, dir: &std::path::Path) -> Vec<String> {
        let mut warnings = Vec::new();
        match AuthStore::try_load_with_warnings(dir, |warning| warnings.push(warning)) {
            // A management command is mid-mutation; keep the current state
            // and look again on the next tick rather than block this worker.
            Ok(None) => Vec::new(),
            Ok(Some(fresh)) => {
                *crate::sync::write(store) = fresh;
                let mut messages: Vec<_> = warnings
                    .iter()
                    .filter(|warning| !self.warnings.contains(warning))
                    .cloned()
                    .collect();
                self.warnings = warnings;
                if self.failure.take().is_some() {
                    messages.push("qsh-server: authorization reload recovered".into());
                }
                messages
            }
            Err(e) => {
                let failure = format!(
                    "qsh-server: cannot reload authorizations; keeping previous authorizations: {e:#}"
                );
                if self.failure.as_ref() == Some(&failure) {
                    Vec::new()
                } else {
                    self.failure = Some(failure.clone());
                    vec![failure]
                }
            }
        }
    }
}

/// Re-read `authorized/` and report admission counters on a timer.
///
/// Revocation has to reach connections that are already open, and those do not
/// necessarily bring new ones with them: reloading only when someone connects
/// would let a client that keeps one connection, and keeps opening sessions on
/// it, hold the rights it started with for as long as nobody else arrives.
fn spawn_store_refresher(
    store: Arc<RwLock<AuthStore>>,
    dir: std::path::PathBuf,
    warnings: Vec<String>,
    counters: Arc<AdmissionCounters>,
    diagnostics: Diagnostics,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut reload_diagnostics = ReloadDiagnostics {
            warnings,
            failure: None,
        };
        let mut ticker = tokio::time::interval(RELOAD_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            counters.report(&diagnostics);
            diagnostics.report_suppressed();
            for message in reload_diagnostics.reload(&store, &dir) {
                diagnostics.emit_administrative(&message);
            }
        }
    })
}

/// Seconds since the Unix epoch, saturating rather than failing.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(i64::MAX)
}

/// The public key the handshake proved possession of.
fn peer_key(conn: &quinn::Connection) -> Result<Fingerprint> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| anyhow!("client presented no certificate"))?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow!("unexpected peer identity type"))?;
    let end_entity = certs
        .first()
        .ok_or_else(|| anyhow!("client presented an empty certificate chain"))?;
    Fingerprint::of_cert(end_entity)
}

/// Did the peer get as far as proving who it was?
enum Authenticated {
    Yes,
    No,
    OverLimit,
}

async fn handle_connection(
    incoming: quinn::Incoming,
    store: Arc<RwLock<AuthStore>>,
    per_key: Arc<PerKeyConnections>,
    session_budget: Arc<SessionBudget>,
    diagnostics: &Diagnostics,
    handshake_permit: (tokio::sync::OwnedSemaphorePermit, SourceSlot),
) -> Result<Authenticated> {
    // An unauthenticated peer must not be able to sit on an admission slot.
    let Ok(handshake) = tokio::time::timeout(HANDSHAKE_GRACE, incoming).await else {
        return Ok(Authenticated::No);
    };
    // Anything up to here is provokable by anyone who can send a packet, so it
    // ends quietly rather than writing a log line per attempt.
    let Ok(conn) = handshake else {
        return Ok(Authenticated::No);
    };
    // The handshake is over; stop occupying that budget.
    drop(handshake_permit);

    let peer = peer_address(&conn);
    let Ok(fingerprint) = peer_key(&conn) else {
        return Ok(Authenticated::No);
    };
    let Some(entry) = crate::sync::read(&store).lookup(&fingerprint).cloned() else {
        return Ok(Authenticated::No);
    };
    if entry.meta.is_expired(unix_now()) {
        conn.close(1u32.into(), b"authorization expired");
        return Ok(Authenticated::No);
    }
    let Some(_key_slot) = per_key.try_acquire(fingerprint) else {
        conn.close(1u32.into(), b"key connection limit reached");
        return Ok(Authenticated::OverLimit);
    };
    // The audit trail of who logged in must not share the peer budget.
    diagnostics.record(|| {
        format!(
            "qsh-server: {peer} authenticated as `{}` (key `{}`)",
            entry.meta.user, entry.name
        )
    });

    serve_connection_sessions(&conn, store, fingerprint, &session_budget, diagnostics).await?;
    Ok(Authenticated::Yes)
}

/// Keep every session attached to its connection until cleanup finishes. A
/// closed connection stops admission, but does not release its quota early.
async fn serve_connection_sessions(
    conn: &quinn::Connection,
    store: Arc<RwLock<AuthStore>>,
    fingerprint: Fingerprint,
    budget: &Arc<SessionBudget>,
    diagnostics: &Diagnostics,
) -> Result<()> {
    let peer = peer_address(conn);
    let mut sessions = JoinSet::new();
    let mut policy_tick = tokio::time::interval(RELOAD_INTERVAL);
    policy_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let outcome = loop {
        let stream = match tokio::select! {
            finished = sessions.join_next(), if !sessions.is_empty() => {
                report_session_join(finished, diagnostics);
                continue;
            }
            _ = policy_tick.tick() => {
                // A withdrawn key's running sessions end with this close, not
                // by their own checks (see `Standing::Withdrawn`).
                let current = crate::sync::read(&store);
                if current
                    .lookup(&fingerprint)
                    .is_none_or(|entry| entry.meta.is_expired(unix_now()))
                {
                    diagnostics.record(|| {
                        format!("qsh-server: {peer} is no longer authorized; closing the connection")
                    });
                    conn.close(1u32.into(), b"authorization withdrawn or expired");
                    break Ok(());
                }
                continue;
            }
            accepted = conn.accept_bi() => accepted,
        } {
            Ok(s) => s,
            Err(
                quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::ConnectionClosed(_)
                | quinn::ConnectionError::LocallyClosed,
            ) => break Ok(()),
            Err(e) => break Err(e).context("accepting a session stream"),
        };
        // Refuse a withdrawn key promptly; handle_session checks again after
        // its request arrives so a pending first frame cannot keep old rights.
        let current = crate::sync::read(&store);
        let allowed = current
            .lookup(&fingerprint)
            .is_some_and(|entry| !entry.meta.is_expired(unix_now()));
        drop(current);
        if !allowed {
            diagnostics.record(|| {
                format!("qsh-server: {peer} is no longer authorized; closing the connection")
            });
            conn.close(1u32.into(), b"authorization withdrawn or expired");
            break Ok(());
        }
        // Admission precedes both body allocation and blocking preparation.
        // A refused stream is reset immediately; it never joins a wait queue.
        let Some(lease) = budget.try_acquire(fingerprint) else {
            let (mut send, mut recv) = stream;
            let _ = send.reset(RESET_ABANDONED.into());
            let _ = recv.stop(RESET_ABANDONED.into());
            diagnostics
                .emit(|| format!("qsh-server: session from {peer} refused: session limit reached"));
            continue;
        };
        let session_store = Arc::clone(&store);
        let session_conn = conn.clone();
        let diagnostics = diagnostics.clone();
        sessions.spawn(async move {
            let (send, recv) = stream;
            if let Err(e) = handle_session(
                send,
                recv,
                session_conn,
                session_store,
                fingerprint,
                lease,
                &diagnostics,
            )
            .await
            {
                diagnostics.emit(|| {
                    format!(
                        "qsh-server: session from {peer} ended: {}",
                        bounded_diagnostic(&e)
                    )
                });
            }
        });
    };
    // Session owners observe conn.closed() and perform their normal async
    // cleanup. Aborting them here would release accounting before reaping.
    while let Some(finished) = sessions.join_next().await {
        report_session_join(Some(finished), diagnostics);
    }
    outcome
}

fn report_session_join(
    finished: Option<std::result::Result<(), tokio::task::JoinError>>,
    diagnostics: &Diagnostics,
) {
    if let Some(Err(error)) = finished {
        diagnostics.emit(|| format!("qsh-server: session task failed: {error}"));
    }
}

/// Validate a request against what this key is allowed to do.
fn authorize_request(entry: &AuthEntry, req: &Request, now_unix: i64) -> Result<()> {
    if entry.meta.is_expired(now_unix) {
        bail!(
            "the authorization for key `{}` has expired; ask an administrator to renew it",
            entry.name
        );
    }
    if req.version != PROTOCOL_VERSION {
        bail!(
            "protocol version mismatch: client speaks {}, server speaks {}",
            req.version,
            PROTOCOL_VERSION
        );
    }
    if let Some(requested) = &req.user {
        if requested != &entry.meta.user {
            bail!(
                "key `{}` is authorized for `{}`, not `{requested}`",
                entry.name,
                entry.meta.user
            );
        }
    }
    match &req.command {
        None => {
            if !entry.meta.allow_shell {
                bail!("key `{}` may not open an interactive shell", entry.name);
            }
        }
        Some(argv) => {
            if argv.is_empty() {
                bail!("empty command");
            }
            if argv
                .first()
                .is_some_and(|program| program.len() > MAX_PROGRAM_LEN)
            {
                bail!("program name is too long");
            }
            if !entry.meta.allow_exec {
                bail!("key `{}` may not execute commands", entry.name);
            }
            if !entry.meta.command_allowed(argv) {
                bail!(
                    "key `{}` may not execute `{}`; permitted: {}",
                    entry.name,
                    argv.first().map_or("", String::as_str),
                    entry.meta.allowed_commands.join(", ")
                );
            }
        }
    }
    Ok(())
}

async fn handle_session(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    store: Arc<RwLock<AuthStore>>,
    fingerprint: Fingerprint,
    lease: SessionLease,
    diagnostics: &Diagnostics,
) -> Result<()> {
    // A stream that never says what it wants must not hold resources open.
    // Only the first frame is on a clock; `control_loop` has to stay
    // deadline-free or an idle interactive shell would be cut off.
    let req = match tokio::time::timeout(FIRST_FRAME_GRACE, read_request(&mut recv)).await {
        Ok(Ok(Some(request))) => request,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(error)) => {
            let error = anyhow!(error).context("reading the qsh/1 session request");
            refuse_session(send, invalid_request_diagnostic(&error), 126).await;
            return Err(error);
        }
        Err(_) => {
            let error = anyhow!("client opened a session but sent no request within 10 seconds");
            refuse_session(send, invalid_request_diagnostic(&error), 126).await;
            return Err(error);
        }
    };

    let start = async {
        let entry = crate::sync::read(&store)
            .lookup(&fingerprint)
            .cloned()
            .ok_or_else(|| anyhow!("client authorization was withdrawn"))?;
        authorize_request(&entry, &req, unix_now())?;
        let grant = RequestGrant::from_request(&req)?;
        let authorized_user = entry.meta.user;
        let restricted = entry.meta.kill_session_processes;
        let lookup_name = authorized_user.clone();

        // Account/group lookups and cgroup setup can block. No authorization
        // lock or Tokio worker waits on them, and no child is spawned inside
        // this cancellation-prone blocking task.
        let blocking_lease = lease.retain();
        let diagnostics = diagnostics.clone();
        let preparation = tokio::task::spawn_blocking(move || {
            let lease = blocking_lease;
            let user = child::resolve_user(&lookup_name)?;
            let identity = child::prepare_identity(&user)?;
            let mut cgroup = restricted
                .then(|| SessionCgroup::create(&user))
                .transpose()?;
            if let Some(cgroup) = &mut cgroup {
                cgroup.set_diagnostics(diagnostics);
            }
            Ok::<_, anyhow::Error>((user, identity, cgroup, lease))
        });
        let (user, identity, cgroup, _prepared_lease) = tokio::select! {
            _ = conn.closed() => return Err(anyhow!("connection closed during session preparation")),
            prepared = preparation => prepared,
        }
        .context("preparing the authorized local account and session cgroup")??;

        // Recheck after slow preparation. A changed user or cleanup policy
        // needs fresh preparation; a withdrawn or narrowed grant cannot spawn.
        {
            let current = crate::sync::read(&store);
            let entry = current
                .lookup(&fingerprint)
                .ok_or_else(|| anyhow!("client authorization was withdrawn"))?;
            authorize_request(entry, &req, unix_now())?;
            if entry.meta.user != authorized_user {
                bail!("client authorization changed its target user");
            }
            if entry.meta.kill_session_processes != restricted {
                bail!("client authorization changed its session cleanup policy");
            }
        }

        if conn.close_reason().is_some() {
            bail!("connection closed before starting the remote process");
        }

        // The periodic session check handles a policy change racing this
        // final check, from the moment exec completes. Do not hold the
        // shared store lock over fork/exec.
        //
        // std's spawn returns once the child has closed its inherited
        // descriptors, before anything in it can block, so the fork runs
        // here. `guard` is declared after `spawned`, so it drops first and
        // signals while the leader is still unreaped.
        let (mut spawned, mut guard, exec) = spawn_guarded(&user, &req, identity, cgroup)?;
        // exec takes as long as the client's filesystem wants. Only the
        // status pipe waits for it, and the retained lease keeps a child
        // stuck there counted until it dies.
        let exec_lease = lease.retain();
        let execing = tokio::task::spawn_blocking(move || {
            let _lease = exec_lease;
            exec.wait()
        });
        tokio::select! {
            _ = conn.closed() => {
                // A disconnect like any other: the cgroup leaf goes only
                // once the child has died.
                abandon(&mut guard, &mut spawned.child, Vec::new()).await?;
                bail!("connection closed while starting the remote process");
            }
            execed = execing => execed.context("starting the remote process")??,
        }
        Ok::<_, anyhow::Error>((spawned, guard, authorized_user, grant, restricted))
    }
    .await;

    let (spawned, guard, authorized_user, grant, restricted) = match start {
        Ok(s) => s,
        Err(e) => {
            // Report the refusal in-band so the client can print it, then end
            // the session with a shell-like status.
            refuse_session(send, bounded_diagnostic(&e), refusal_status(&e)).await;
            return Err(e);
        }
    };

    let authorization = LiveAuthorization {
        store,
        fingerprint,
        grant,
        authorized_user,
        restricted,
    };
    let result = run_session(send, recv, conn, authorization, spawned, guard, diagnostics).await;
    drop(lease);
    result
}

/// Fork the child with its cleanup already owned: dropping what this returns,
/// at any point before the session takes it, kills the job.
fn spawn_guarded(
    user: &nix::unistd::User,
    req: &Request,
    identity: child::PreparedIdentity,
    cgroup: Option<SessionCgroup>,
) -> Result<(Spawned, ProcessGroupGuard, child::PendingExec)> {
    let (spawned, exec) = child::spawn_prepared(user, req, identity, cgroup.as_ref())?;
    let guard = ProcessGroupGuard::with_cgroup(spawned.child.id(), cgroup);
    Ok((spawned, guard, exec))
}

/// A shell's status for a session that could not start: 127 when the program
/// does not exist, which rsync and scripts recognise, 126 for anything else.
fn refusal_status(error: &anyhow::Error) -> i32 {
    if error.is::<child::ProgramNotFound>() {
        127
    } else {
        126
    }
}

async fn refuse_session(send: quinn::SendStream, message: String, code: i32) {
    let mut stream = SessionStream::new(send);
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
        let _ = stream.write(&Frame::Error(message)).await;
        let _ = stream
            .write(&Frame::Exit(ExitStatus { code, signal: None }))
            .await;
        stream.finish().await;
    })
    .await;
}

fn invalid_request_diagnostic(error: &anyhow::Error) -> String {
    bounded_diagnostic(&anyhow!(
        "invalid qsh/1 session request: {error:#}; limits: {MAX_REQUEST} request bytes, \
         {MAX_ARGS} arguments, {MAX_ENV} environment entries, {MAX_VALUE_BYTES} bytes per \
         argument or environment value, and {MAX_NAME_BYTES} bytes per name"
    ))
}

/// Diagnostics can contain client-supplied request fields. Keep each message
/// short and single-line for both the server log and the in-band refusal.
fn bounded_diagnostic(error: &anyhow::Error) -> String {
    const MAX_CHARS: usize = 512;
    let mut bounded = String::new();
    for (index, ch) in format!("{error:#}").chars().enumerate() {
        if index == MAX_CHARS {
            bounded.push('…');
            break;
        }
        bounded.push(if ch.is_control() { ' ' } else { ch });
    }
    bounded
}

#[derive(Debug)]
enum RequestGrant {
    Shell,
    Exec(String),
}

struct LiveAuthorization {
    store: Arc<RwLock<AuthStore>>,
    fingerprint: Fingerprint,
    grant: RequestGrant,
    authorized_user: String,
    restricted: bool,
}

impl RequestGrant {
    fn from_request(request: &Request) -> Result<Self> {
        match &request.command {
            None => Ok(Self::Shell),
            Some(argv) => argv
                .first()
                .cloned()
                .map(Self::Exec)
                .ok_or_else(|| anyhow!("empty command")),
        }
    }
}

/// Where a running session stands after the authorization store changed.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    Allowed,
    /// The key is gone or expired. The connection watch closes the whole
    /// connection with a reason and logs it, and the session ends with it.
    /// The session must not stop first: its stream reset would reach the
    /// client ahead of the reason, and a client that gives up on the reset
    /// could close the connection before the withdrawal is logged.
    Withdrawn,
    /// The key may still connect, but no longer for this session.
    Narrowed(Narrowed),
}

/// What an administrator's policy change took away from a running session.
#[derive(Debug, PartialEq, Eq)]
struct Narrowed {
    key: String,
    why: String,
}

/// What the client is told when its session ends because of [`Narrowed`].
/// Deliberately generic: the key holder learns that its permissions changed,
/// the server log says which.
const NARROWED_NOTICE: &str = "the server ended this session: this key's permissions changed";

fn standing(auth: &LiveAuthorization) -> Standing {
    let current = crate::sync::read(&auth.store);
    let Some(entry) = current.lookup(&auth.fingerprint) else {
        return Standing::Withdrawn;
    };
    if entry.meta.is_expired(unix_now()) {
        return Standing::Withdrawn;
    }
    let meta = &entry.meta;
    let why = if meta.user != auth.authorized_user {
        format!(
            "it now logs in as `{}`, not `{}`",
            meta.user, auth.authorized_user
        )
    } else if meta.kill_session_processes != auth.restricted {
        "its session cleanup policy changed".to_owned()
    } else {
        match &auth.grant {
            RequestGrant::Shell if !meta.allow_shell => {
                "login shells are no longer allowed".to_owned()
            }
            RequestGrant::Exec(_) if !meta.allow_exec => {
                "commands are no longer allowed".to_owned()
            }
            RequestGrant::Exec(program)
                if !meta.allowed_commands.is_empty()
                    && !meta
                        .allowed_commands
                        .iter()
                        .any(|allowed| allowed == program) =>
            {
                format!("`{program}` is no longer an allowed command")
            }
            _ => return Standing::Allowed,
        }
    };
    Standing::Narrowed(Narrowed {
        key: entry.name.clone(),
        why,
    })
}

/// Kills the remote job if the session goes away.
///
/// Tokio deliberately leaves a child running when its handle is dropped, so
/// without this a client that is killed — or a server that is shutting down —
/// would leave `sleep 3600` behind forever. The guard fires on every exit path
/// including task cancellation, which is the one path an `async` cleanup step
/// could never cover.
///
/// Ordinary sessions guard the initial process group. For keys that opt into
/// strict cleanup, the child joins a private cgroup before exec and the guard
/// kills that entire cgroup on every ending, including a successful one.
struct ProcessGroupGuard {
    pid: Option<u32>,
    cgroup: Option<SessionCgroup>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self { pid, cgroup: None }
    }

    fn with_cgroup(pid: Option<u32>, cgroup: Option<SessionCgroup>) -> Self {
        let mut guard = Self::new(pid);
        guard.cgroup = cgroup;
        guard
    }

    /// Stop guarding the group.
    ///
    /// Only correct once the leader has exited and its output has ended: at
    /// end of file, or for a PTY, once the terminal went quiet or was left
    /// to another process that still holds it, as after a normal exit. Or
    /// once the session's cgroup has been killed, which reaches every
    /// process in it. Reaping the leader after disarming cannot race a later
    /// group signal.
    fn disarm(&mut self) {
        self.pid = None;
    }

    /// A successful session is still an ending for a restricted cgroup: any
    /// detached descendants must die before we report completion.
    fn complete(&mut self) -> Result<()> {
        self.kill_restricted()?;
        self.disarm();
        Ok(())
    }

    fn kill_restricted(&mut self) -> Result<()> {
        if let Some(cgroup) = &mut self.cgroup {
            cgroup.kill()?;
            self.disarm();
        }
        Ok(())
    }

    async fn clean_cgroup(&mut self) -> Result<()> {
        if let Some(cgroup) = &mut self.cgroup {
            cgroup.remove_empty().await?;
        }
        Ok(())
    }

    /// Ask the job to go away, escalating if it will not.
    ///
    /// The pid stays in place across both grace periods. Taking it up front
    /// would disarm the guard while this spends time awaiting, so a daemon
    /// shutdown could leave a job that ignores `SIGHUP` and `SIGTERM` behind.
    async fn terminate(&mut self) -> Result<()> {
        if let Some(cgroup) = &mut self.cgroup {
            match cgroup.kill() {
                Ok(()) => {
                    self.disarm();
                    return Ok(());
                }
                Err(error) => {
                    self.terminate_group().await;
                    return Err(error);
                }
            }
        }
        self.terminate_group().await;
        Ok(())
    }

    async fn terminate_group(&mut self) {
        let Some(pid) = self.pid else { return };
        child::signal_process_group(pid, libc::SIGHUP);
        // Keep the leader waitable so its PID/PGID cannot be reused. Its exit
        // does not prove that the rest of the group has exited: descendants
        // need the full grace period to handle each signal and clean up.
        tokio::time::sleep(TERMINATE_GRACE).await;
        child::signal_process_group(pid, libc::SIGTERM);
        tokio::time::sleep(TERMINATE_GRACE).await;
        child::signal_process_group(pid, libc::SIGKILL);
        self.pid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            // No async available here, so skip straight to the signal that
            // cannot be ignored.
            child::signal_process_group(pid, libc::SIGKILL);
        }
    }
}

/// Observe leader exit without reaping it. The reserved PID prevents later
/// group and terminal signals from targeting an unrelated process.
#[allow(
    unsafe_code,
    reason = "waitid with WNOWAIT preserves the child PID until cleanup"
)]
async fn wait_for_leader_exit(pid: Option<u32>) -> Result<()> {
    let pid = pid.ok_or_else(|| anyhow!("remote child has no PID"))?;
    let id = libc::id_t::try_from(pid).context("remote child PID is out of range")?;
    loop {
        // SAFETY: zeroed siginfo_t is the writable output buffer for waitid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                &raw mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("observing remote process exit");
        }
        if unsafe { info.si_pid() } != 0 {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "the session lifecycle keeps the unreaped child and signal guard in one owner"
)]
async fn run_session(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    conn: quinn::Connection,
    authorization: LiveAuthorization,
    spawned: Spawned,
    guard: ProcessGroupGuard,
    diagnostics: &Diagnostics,
) -> Result<()> {
    let Spawned { mut child, io } = spawned;
    let pid = child.id();
    // Rebound after `child` so it drops first: the group signal must land
    // while the leader is still unreaped.
    let mut guard = guard;

    let (tx, mut rx) = mpsc::channel::<Frame>(OUTPUT_QUEUE_FRAMES);

    // Single writer for the stream: stdout, stderr and the exit status all
    // funnel through here, so frames never interleave.
    let mut writer = AbortOnDrop::new(tokio::spawn(async move {
        let mut stream = SessionStream::new(send);
        while let Some(frame) = rx.recv().await {
            if stream.write(&frame).await.is_err() {
                break;
            }
        }
        stream.finish().await;
    }));

    if tx.send(Frame::Started).await.is_err() {
        writer.stop().await;
        let stopped = guard.terminate().await;
        let _ = child.wait().await;
        stopped?;
        guard.clean_cgroup().await?;
        bail!("client closed the session before it started");
    }

    let mut outputs = Vec::new();
    let stdin_sink: Box<dyn AsyncWrite + Unpin + Send>;
    let pty_fd: Option<OwnedFd>;

    match io {
        ChildIo::Pty(master) => {
            pty_fd = match master.try_clone_fd() {
                Ok(fd) => Some(fd),
                Err(e) => {
                    writer.stop().await;
                    let stopped = guard.terminate().await;
                    let _ = child.wait().await;
                    stopped?;
                    guard.clean_cgroup().await?;
                    return Err(e).context("duplicating PTY descriptor for resize");
                }
            };
            let (r, w) = tokio::io::split(master);
            stdin_sink = Box::new(w);
            outputs.push(spawn_pump(r, tx.clone(), Frame::Stdout));
        }
        ChildIo::Pipes {
            stdin,
            stdout,
            stderr,
        } => {
            pty_fd = None;
            stdin_sink = Box::new(stdin);
            outputs.push(spawn_pump(stdout, tx.clone(), Frame::Stdout));
            outputs.push(spawn_pump(stderr, tx.clone(), Frame::Stderr));
        }
    }

    // Keep control alive through output drain. Connection closure and policy
    // changes are watched independently, even if control blocks on child stdin.
    let is_pty = pty_fd.is_some();
    let (events_tx, mut events_rx) = mpsc::channel::<ControlEvent>(32);
    let mut control = AbortOnDrop::new(tokio::spawn(control_loop(
        recv, stdin_sink, is_pty, events_tx,
    )));
    let mut policy_tick = tokio::time::interval(RELOAD_INTERVAL);
    policy_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Observe exit without reaping: a zombie keeps the leader's PID reserved
    // until every possible process-group signal has been sent.
    // `Err(Some(_))`: a policy change took this session away; `Err(None)`:
    // the client or the connection is gone, which is also how a withdrawn
    // key ends a session.
    let leader_exited = loop {
        tokio::select! {
            exited = wait_for_leader_exit(pid) => {
                if let Err(error) = exited {
                    diagnostics.emit(|| format!("qsh-server: could not observe child exit: {error:#}"));
                    break Err(None);
                }
                break Ok(());
            }
            _ = &mut control => break Err(None),
            _ = conn.closed() => break Err(None),
            event = events_rx.recv() => {
                if let Some(event) = event {
                    apply_control_event(event, pty_fd.as_ref(), pid);
                } else {
                    break Err(None);
                }
            }
            _ = policy_tick.tick() => match standing(&authorization) {
                Standing::Allowed | Standing::Withdrawn => {}
                Standing::Narrowed(narrowed) => break Err(Some(narrowed)),
            },
        }
    };
    if let Err(narrowed) = leader_exited {
        control.stop().await;
        if let Some(narrowed) = narrowed {
            let peer = peer_address(&conn);
            return end_narrowed(
                &mut guard,
                &mut child,
                outputs,
                tx,
                writer,
                peer,
                narrowed,
                diagnostics,
            )
            .await;
        }
        writer.stop().await;
        return abandon(&mut guard, &mut child, outputs).await;
    }

    // In strict mode, descendants must die as soon as the leader exits.
    // Waiting for pipe EOF first would hang forever if a detached descendant
    // keeps stdout open, and would never reach the cgroup cleanup below.
    if let Err(error) = guard.kill_restricted() {
        control.stop().await;
        writer.stop().await;
        stop_outputs(outputs).await;
        let _ = guard.terminate().await;
        let _ = child.wait().await;
        let _ = guard.clean_cgroup().await;
        return Err(error);
    }

    // The leader is gone, but its descendants may still hold the output open.
    // Drain with disconnect and policy watches still running. Pin the drain
    // future so a timer tick never restarts a partly completed drain.
    let drained = {
        let pending = drain(&mut outputs, pty_fd.as_ref());
        tokio::pin!(pending);
        loop {
            tokio::select! {
                result = &mut pending => break Ok(result),
                _ = &mut control => break Err(None),
                _ = conn.closed() => break Err(None),
                event = events_rx.recv() => {
                    if let Some(event) = event {
                        apply_control_event(event, pty_fd.as_ref(), pid);
                    } else {
                        break Err(None);
                    }
                }
                _ = policy_tick.tick() => match standing(&authorization) {
                    Standing::Allowed | Standing::Withdrawn => {}
                    Standing::Narrowed(narrowed) => break Err(Some(narrowed)),
                },
            }
        }
    };
    let drained = match drained {
        Ok(drained) => drained,
        Err(narrowed) => {
            control.stop().await;
            if let Some(narrowed) = narrowed {
                let peer = peer_address(&conn);
                return end_narrowed(
                    &mut guard,
                    &mut child,
                    outputs,
                    tx,
                    writer,
                    peer,
                    narrowed,
                    diagnostics,
                )
                .await;
            }
            writer.stop().await;
            return abandon(&mut guard, &mut child, outputs).await;
        }
    };
    control.stop().await;

    let exit = match drained {
        Drained::Fully => {
            // Everything produced before exit has been handed on, unless
            // another process still holds the terminal: then the drain
            // deadline may have dropped the rest (`drain_terminal`). Ordinary
            // sessions permit deliberately detached work; restricted sessions
            // have already killed their cgroup before output drain.
            if let Err(error) = guard.complete() {
                writer.stop().await;
                let _ = guard.terminate().await;
                let _ = child.wait().await;
                let _ = guard.clean_cgroup().await;
                return Err(error);
            }
            let status = match child.wait().await.context("reaping the remote process") {
                Ok(status) => status,
                Err(error) => {
                    writer.stop().await;
                    let _ = guard.clean_cgroup().await;
                    return Err(error);
                }
            };
            if let Err(error) = guard.clean_cgroup().await {
                writer.stop().await;
                return Err(error);
            }
            ExitStatus {
                code: status.code().unwrap_or(0),
                signal: status.signal(),
            }
        }
        // Never hand back a successful status over a truncated stream: a
        // caller redirecting our stdout to a file would silently keep a short
        // copy and believe it. The job does not get to survive this either —
        // it is still wired to a session that is ending badly.
        Drained::Incomplete(why) => {
            // Deliberately non-blocking. The usual way to get here is a writer
            // stuck on a peer that has stopped reading, and awaiting this send
            // would wait for exactly that blockage to clear.
            let _ = tx.try_send(Frame::Error(format!(
                "the remote output could not be delivered in full: {why}"
            )));
            ExitStatus {
                code: 255,
                signal: None,
            }
        }
    };

    // Kill the job before trying to talk to a peer that may never answer.
    if matches!(drained, Drained::Incomplete(_)) {
        let stopped = guard.terminate().await;
        let _ = child.wait().await;
        let cleaned = guard.clean_cgroup().await;
        if let Err(error) = stopped.and(cleaned) {
            writer.stop().await;
            return Err(error);
        }
    }

    // The writer finishes the stream itself once the channel closes. If it is
    // still stuck on a peer that is not reading, cancel it and wait for that
    // to take effect: dropping the handle would detach a task that still owns
    // the stream, and quinn treats a dropped `SendStream` as a graceful finish
    // that goes on retransmitting. `SessionStream` resets it on the way out
    // instead, which is the honest ending for a session nobody is listening to.
    let delivered = if matches!(drained, Drained::Fully) {
        // The output has ended: for pipes every byte was read. For a PTY
        // that another process still holds, the deadline may have dropped a
        // chunk already read and whatever was still unread (`drain_terminal`).
        // What remains is putting the rest on the wire, and the frame queue
        // and QUIC's send buffer can hold megabytes that a slow or briefly
        // interrupted path takes far longer than any fixed grace to carry.
        // Cutting that short is the truncation `drain` refuses for pipes, so
        // wait as long as the connection lives and the key may still use it;
        // the idle timeout decides when the peer is gone.
        let delivery = async {
            let _ = tx.send(Frame::Exit(exit)).await;
            drop(tx);
            let _ = (&mut writer).await;
        };
        tokio::pin!(delivery);
        loop {
            tokio::select! {
                () = &mut delivery => break true,
                _ = conn.closed() => break false,
                _ = policy_tick.tick() => match standing(&authorization) {
                    Standing::Allowed | Standing::Withdrawn => {}
                    Standing::Narrowed(narrowed) => {
                        record_narrowed(diagnostics, peer_address(&conn), &narrowed);
                        break false;
                    }
                },
            }
        }
    } else {
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, tx.send(Frame::Exit(exit))).await;
        drop(tx);
        tokio::time::timeout(SHUTDOWN_GRACE, &mut writer)
            .await
            .is_ok()
    };
    if !delivered {
        writer.stop().await;
    }
    Ok(())
}

/// A policy change took this session away while the key may still connect.
///
/// A withdrawn key's connection is closed with a reason; this session ends on
/// its own, so it says why in-band before the job is stopped. A bare stream
/// reset would tell the user nothing, and the administrator would find no
/// trace of what their change ended.
#[allow(clippy::too_many_arguments)]
async fn end_narrowed(
    guard: &mut ProcessGroupGuard,
    child: &mut tokio::process::Child,
    outputs: Vec<Pump>,
    tx: mpsc::Sender<Frame>,
    mut writer: AbortOnDrop<()>,
    peer: SocketAddr,
    narrowed: Narrowed,
    diagnostics: &Diagnostics,
) -> Result<()> {
    record_narrowed(diagnostics, peer, &narrowed);
    // No more output after the notice: the pumps hold the other senders.
    stop_outputs(outputs).await;
    let notice = async {
        let _ = tx.send(Frame::Error(NARROWED_NOTICE.to_owned())).await;
        let _ = tx
            .send(Frame::Exit(ExitStatus {
                code: 255,
                signal: None,
            }))
            .await;
        drop(tx);
        let _ = (&mut writer).await;
    };
    if tokio::time::timeout(SHUTDOWN_GRACE, notice).await.is_err() {
        writer.stop().await;
    }
    let stopped = guard.terminate().await;
    let _ = child.wait().await;
    stopped?;
    guard.clean_cgroup().await?;
    Ok(())
}

/// The audit line for [`Narrowed`]: an administrator's change ended a session,
/// which, like a withdrawn authorization, must not share the peer budget.
fn record_narrowed(diagnostics: &Diagnostics, peer: SocketAddr, narrowed: &Narrowed) {
    diagnostics.record(|| {
        format!(
            "qsh-server: {peer} (key `{}`): ended a session its authorization no longer allows: {}",
            narrowed.key, narrowed.why
        )
    });
}

/// The client is gone: kill the job, reap it, and stop.
///
/// There is nobody left to send an exit status to, so this is not an error.
async fn abandon(
    guard: &mut ProcessGroupGuard,
    child: &mut tokio::process::Child,
    outputs: Vec<Pump>,
) -> Result<()> {
    stop_outputs(outputs).await;
    // Reap only after the last signal; otherwise this PID can be recycled
    // while a descendant still holds output or the guard is escalating.
    let stopped = guard.terminate().await;
    let _ = child.wait().await;
    stopped?;
    guard.clean_cgroup().await?;
    Ok(())
}

async fn stop_outputs(outputs: Vec<Pump>) {
    for pump in &outputs {
        pump.task.abort();
    }
    for pump in outputs {
        pump.task.stop().await;
    }
}

/// Did every byte of the child's output make it onto the wire?
enum Drained {
    Fully,
    Incomplete(&'static str),
}

/// Collect the output pumps once the remote process has exited.
///
/// A pipe is drained without a deadline: the kernel reports EOF when its last
/// writer closes it, so waiting is exactly as long as there is still output to
/// deliver, and cutting that short on a timer is what turned a slow reader
/// into a truncated file with a successful exit status.
///
/// A PTY gets deadlines, because it has no last-writer guarantee — a job
/// backgrounded from an interactive shell holds the slave open indefinitely.
/// See [`drain_terminal`].
///
/// The handles stay borrowed so that a cancelled drain leaves them intact for
/// the caller to abort.
async fn drain(tasks: &mut [Pump], terminal: Option<&OwnedFd>) -> Drained {
    let mut result = Drained::Fully;
    for pump in tasks.iter_mut() {
        let end = if let Some(terminal) = terminal {
            drain_terminal(pump, terminal).await
        } else {
            (&mut pump.task).await.unwrap_or(PumpEnd::Failed)
        };
        match end {
            PumpEnd::Eof | PumpEnd::CutoffIdle => {}
            PumpEnd::ReadError => result = Drained::Incomplete("read error"),
            PumpEnd::ClientGone => result = Drained::Incomplete("client stopped reading"),
            PumpEnd::CutoffPending => {
                result = Drained::Incomplete("output remained buffered at the PTY drain deadline");
            }
            PumpEnd::Failed => result = Drained::Incomplete("output task failed"),
        }
    }
    result
}

/// Finish a PTY's output once its leader has exited.
///
/// The pump ends at end of file or at the first [`PTY_QUIET`] gap in the
/// output. Time spent handing a chunk to a slow client does not count as a
/// gap, so a backlog is not cut short. At [`DRAIN_GRACE`] it stops outright,
/// and drops a chunk it could not hand over.
///
/// Whether that fails the session depends on who else has the terminal open.
/// While another process does, usually a job the leader left behind, this
/// ends like a quiet terminal and the session reports the leader's status,
/// whoever wrote the chunk. A job that writes faster than the path carries
/// can leave one at any deadline, however steadily the client reads, and from
/// here that looks the same as the leader's own last output held up by a
/// client that stopped reading, beside a job that writes nothing. So what is
/// lost, the chunk and whatever is still unread in the terminal, can be the
/// leader's output too; `exit` ends the session all the same. With nobody
/// else left on the terminal, everything left is the session's own, and the
/// output is incomplete.
async fn drain_terminal(pump: &mut Pump, terminal: &OwnedFd) -> PumpEnd {
    if let Some(exited) = pump.leader_exited.take() {
        let _ = exited.send(());
    }
    if let Ok(joined) = tokio::time::timeout(DRAIN_GRACE, &mut pump.task).await {
        return joined.unwrap_or(PumpEnd::Failed);
    }
    if let Some(cancel) = pump.cancel.take() {
        let _ = cancel.send(());
    }
    match (&mut pump.task).await.unwrap_or(PumpEnd::Failed) {
        PumpEnd::CutoffPending if held_open(terminal) => PumpEnd::CutoffIdle,
        end => end,
    }
}

/// Does anything besides the server still have this terminal open?
///
/// Once the leader has exited, that is usually a job it left behind. This
/// relies on the kernel reporting a hangup on the master as soon as the last
/// descriptor for the other side is closed, with output still unread or not,
/// as Linux does. Only a `poll` that reports nothing at all counts as yes: a
/// hangup, an error or a failed call means no, and the session ends as
/// incomplete.
fn held_open(terminal: &OwnedFd) -> bool {
    let mut fds = [PollFd::new(terminal.as_fd(), PollFlags::empty())];
    nix::poll::poll(&mut fds, PollTimeout::ZERO) == Ok(0)
}

/// How an output pump finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PumpEnd {
    /// The stream reached a real end of file; everything was forwarded.
    Eof,
    /// Reading the child's output failed part way through.
    ReadError,
    /// Nobody is left to receive the frames.
    ClientGone,
    /// The PTY went quiet after its leader exited, or the drain deadline
    /// arrived while waiting for more output, or with a chunk in hand while
    /// another process still has the terminal open.
    CutoffIdle,
    /// The PTY drain deadline arrived with a chunk still awaiting delivery.
    /// [`drain_terminal`] decides whether that fails the session.
    CutoffPending,
    /// The forwarding task itself did not finish.
    Failed,
}

/// The session's send stream, which is never simply dropped.
///
/// A `SendStream` that goes out of scope is *finished* by quinn, which keeps
/// retransmitting whatever is buffered. That is the wrong ending for a session
/// being abandoned because the peer stopped reading: the point is to stop.
/// This resets it instead, unless it was finished deliberately.
struct SessionStream {
    send: Option<quinn::SendStream>,
}

impl SessionStream {
    fn new(send: quinn::SendStream) -> Self {
        Self { send: Some(send) }
    }

    async fn write(&mut self, frame: &Frame) -> std::io::Result<()> {
        match self.send.as_mut() {
            Some(send) => write_frame(send, frame).await,
            None => Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
        }
    }

    /// End the stream properly and wait for the peer to acknowledge it.
    ///
    /// The stream stays inside the guard across every await here, and the
    /// guard is disarmed only once the peer has acknowledged the whole thing.
    /// Taking it out first would mean a cancellation during `flush` or
    /// `stopped` — the caller bounds both with a timeout — dropped a bare
    /// `SendStream`, which quinn implicitly *finishes* and goes on
    /// retransmitting: precisely the ending this type exists to remove. quinn
    /// allows `reset` after `finish`, abandoning whatever is still buffered,
    /// so staying armed through all of this costs nothing and an error on any
    /// step leaves it armed on purpose.
    async fn finish(&mut self) {
        let Some(send) = self.send.as_mut() else {
            return;
        };
        if send.flush().await.is_err() {
            return;
        }
        if send.finish().is_err() {
            return;
        }
        if send.stopped().await.is_err() {
            return;
        }
        // Acknowledged in full; there is nothing left to reset.
        self.send = None;
    }
}

impl Drop for SessionStream {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(RESET_ABANDONED.into());
        }
    }
}

/// One output stream being forwarded. A PTY's pump is told when the leader
/// exits, so it can end once the terminal goes quiet, and has a cooperative
/// drain cutoff.
struct Pump {
    task: AbortOnDrop<PumpEnd>,
    leader_exited: Option<tokio::sync::oneshot::Sender<()>>,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

/// Spawned session tasks must stop when their parent is canceled. A bare
/// `JoinHandle` detaches on drop and could keep I/O alive after cleanup.
#[derive(Debug)]
struct AbortOnDrop<T> {
    task: tokio::task::JoinHandle<T>,
    joined: bool,
}

impl<T> AbortOnDrop<T> {
    fn new(task: tokio::task::JoinHandle<T>) -> Self {
        Self {
            task,
            joined: false,
        }
    }

    fn abort(&self) {
        self.task.abort();
    }

    /// A select branch may already have consumed the task's result. Awaiting
    /// that completed `JoinHandle` again would panic instead of cleaning up.
    async fn stop(self) {
        self.abort();
        if !self.joined {
            let _ = self.await;
        }
    }
}

impl<T> Future for AbortOnDrop<T> {
    type Output = std::result::Result<T, tokio::task::JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let result = Pin::new(&mut self.task).poll(cx);
        if result.is_ready() {
            self.joined = true;
        }
        result
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start forwarding one output stream of the child into frames.
fn spawn_pump<R: AsyncRead + Unpin + Send + 'static>(
    src: R,
    tx: mpsc::Sender<Frame>,
    wrap: fn(Vec<u8>) -> Frame,
) -> Pump {
    let (leader_exited, exited) = tokio::sync::oneshot::channel();
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    Pump {
        task: AbortOnDrop::new(tokio::spawn(pump(src, tx, wrap, exited, cancelled))),
        leader_exited: Some(leader_exited),
        cancel: Some(cancel),
    }
}

async fn pump<R: AsyncRead + Unpin>(
    mut src: R,
    tx: mpsc::Sender<Frame>,
    wrap: fn(Vec<u8>) -> Frame,
    mut exited: tokio::sync::oneshot::Receiver<()>,
    mut cancelled: tokio::sync::oneshot::Receiver<()>,
) -> PumpEnd {
    let mut buf = vec![0u8; CHUNK];
    let mut leader_gone = false;
    loop {
        // `read` is cancel-safe. Only this branch can stop without owing a chunk.
        let read = tokio::select! {
            biased;
            _ = &mut cancelled => return PumpEnd::CutoffIdle,
            _ = &mut exited, if !leader_gone => {
                leader_gone = true;
                continue;
            }
            () = tokio::time::sleep(PTY_QUIET), if leader_gone => return PumpEnd::CutoffIdle,
            read = src.read(&mut buf) => read,
        };
        match read {
            Ok(0) => return PumpEnd::Eof,
            Err(_) => return PumpEnd::ReadError,
            Ok(n) => {
                let Some(chunk) = buf.get(..n) else {
                    return PumpEnd::ReadError;
                };
                // Cancelling a pending send discards this chunk, so the pump
                // itself reports that it dropped one. No shared flag or task
                // cancellation timing is needed to reconstruct that fact.
                let sent = tokio::select! {
                    biased;
                    _ = &mut cancelled => return PumpEnd::CutoffPending,
                    sent = tx.send(wrap(chunk.to_vec())) => sent,
                };
                if sent.is_err() {
                    return PumpEnd::ClientGone;
                }
            }
        }
    }
}

/// Handle everything the client sends after the request.
#[derive(Debug, Clone, Copy)]
enum ControlEvent {
    Resize(PtySize),
    Signal(i32),
}

fn apply_control_event(event: ControlEvent, pty_fd: Option<&OwnedFd>, pid: Option<u32>) {
    match event {
        ControlEvent::Resize(size) => resize(pty_fd, pid, size),
        ControlEvent::Signal(sig) => {
            if let Some(pid) = pid {
                child::signal_process_group(pid, sig);
            }
        }
    }
}

async fn control_loop(
    mut recv: quinn::RecvStream,
    stdin_sink: Box<dyn AsyncWrite + Unpin + Send>,
    is_pty: bool,
    events: mpsc::Sender<ControlEvent>,
) {
    let mut stdin_sink = Some(stdin_sink);
    loop {
        match read_frame(&mut recv).await {
            Ok(Some(Frame::Stdin(data))) => {
                if let Some(sink) = stdin_sink.as_mut() {
                    match write_stdin_or_peer_closed(&mut recv, sink.as_mut(), &data).await {
                        StdinWrite::Written => {}
                        StdinWrite::SinkClosed => stdin_sink = None,
                        StdinWrite::PeerGone => break,
                    }
                }
            }
            Ok(Some(Frame::StdinEof)) => {
                if is_pty {
                    // A terminal has no "close one end": dropping our write
                    // half would leave the read half owning the same master,
                    // so the child would never see EOF.
                    //
                    // Two EOTs, not one. In canonical mode `^D` makes the
                    // pending input readable, and only yields a zero-length
                    // read — the actual end of file — when the queue is
                    // already empty. Input that does not end in a newline
                    // therefore consumes the first one just to flush the last
                    // partial line, and `printf hello | qsh -t host cat`
                    // would hang waiting for a second. Sending both is
                    // harmless when the queue was already empty: the reader
                    // has stopped by then.
                    if let Some(sink) = stdin_sink.as_mut() {
                        match write_stdin_or_peer_closed(&mut recv, sink.as_mut(), &[EOT, EOT])
                            .await
                        {
                            StdinWrite::Written => {
                                let flushed = tokio::select! {
                                    _ = recv.received_reset() => StdinWrite::PeerGone,
                                    result = sink.flush() => {
                                        if result.is_ok() { StdinWrite::Written } else { StdinWrite::SinkClosed }
                                    }
                                };
                                match flushed {
                                    StdinWrite::Written => {}
                                    StdinWrite::SinkClosed => stdin_sink = None,
                                    StdinWrite::PeerGone => break,
                                }
                            }
                            StdinWrite::SinkClosed => stdin_sink = None,
                            StdinWrite::PeerGone => break,
                        }
                    }
                } else {
                    // Dropping the writer closes the pipe, which the child
                    // sees as EOF.
                    stdin_sink = None;
                }
            }
            Ok(Some(Frame::Resize(size))) => {
                if events.send(ControlEvent::Resize(size)).await.is_err() {
                    break;
                }
            }
            Ok(Some(Frame::Signal(name))) => {
                if let Some(sig) = signal_number(&name) {
                    if events.send(ControlEvent::Signal(sig)).await.is_err() {
                        break;
                    }
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
}

/// Child stdin can block forever when the program stops reading. A peer reset
/// or FIN must still end the control task so the session guard can clean up.
/// A closed child stdin is different: keep consuming client frames so stdout
/// and the child's exit status can still be delivered.
enum StdinWrite {
    Written,
    SinkClosed,
    PeerGone,
}

async fn write_stdin_or_peer_closed(
    recv: &mut quinn::RecvStream,
    sink: &mut (dyn AsyncWrite + Unpin + Send),
    data: &[u8],
) -> StdinWrite {
    tokio::select! {
        _ = recv.received_reset() => StdinWrite::PeerGone,
        result = sink.write_all(data) => {
            if result.is_ok() { StdinWrite::Written } else { StdinWrite::SinkClosed }
        },
    }
}

fn resize(pty_fd: Option<&OwnedFd>, pid: Option<u32>, size: PtySize) {
    let Some(fd) = pty_fd else { return };
    if pty::set_size(fd.as_raw_fd(), size).is_ok() {
        if let Some(pid) = pid {
            child::signal_process_group(pid, libc::SIGWINCH);
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a failing assertion should panic loudly; that is the point of a test"
)]
mod tests {
    use super::*;
    use crate::config::AuthMeta;

    use std::os::unix::process::CommandExt as _;

    fn entry(meta: AuthMeta) -> AuthEntry {
        let (pem, _) = crypto::generate_identity("t", &["t".into()], 30).unwrap();
        AuthEntry {
            name: "test".into(),
            fingerprint: Fingerprint::of_cert(&crypto::cert_from_pem(&pem).unwrap()).unwrap(),
            meta,
        }
    }

    #[test]
    fn per_key_connection_limit_preserves_other_keys_and_releases_slots() {
        let limiter = Arc::new(PerKeyConnections::default());
        let first = entry(AuthMeta::default()).fingerprint;
        let second = entry(AuthMeta::default()).fingerprint;
        let mut held = (0..MAX_CONNECTIONS_PER_KEY)
            .map(|_| limiter.try_acquire(first).unwrap())
            .collect::<Vec<_>>();
        assert!(limiter.try_acquire(first).is_none());
        assert!(limiter.try_acquire(second).is_some());
        held.pop();
        assert!(limiter.try_acquire(first).is_some());
    }

    #[tokio::test]
    async fn stopping_a_joined_task_does_not_poll_its_result_twice() {
        let mut task = AbortOnDrop::new(tokio::spawn(async {}));
        (&mut task).await.unwrap();
        task.stop().await;
    }

    #[tokio::test]
    async fn stopping_a_task_waits_for_its_owned_resources() {
        let (started, running) = tokio::sync::oneshot::channel();
        let (released, dropped) = tokio::sync::oneshot::channel::<()>();
        let task = AbortOnDrop::new(tokio::spawn(async move {
            let _resource = released;
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        }));
        running.await.unwrap();
        task.stop().await;
        // The sender is dropped by actual task cancellation, rather than a
        // detached task merely having received its abort request.
        assert!(dropped.await.is_err());
    }

    #[tokio::test]
    async fn observing_leader_exit_keeps_it_waitable() {
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        let pid = child.id();
        tokio::time::timeout(Duration::from_secs(5), wait_for_leader_exit(pid))
            .await
            .unwrap()
            .unwrap();
        // WNOWAIT reports the same completed child again: it was not reaped.
        wait_for_leader_exit(pid).await.unwrap();
        assert_eq!(child.wait().await.unwrap().code(), Some(7));
    }

    fn request(command: Option<&[&str]>) -> Request {
        Request {
            version: PROTOCOL_VERSION,
            user: None,
            command: command.map(|c| c.iter().map(|s| (*s).to_owned()).collect()),
            pty: None,
            env: Vec::new(),
        }
    }

    #[test]
    fn reload_warnings_follow_entry_changes_and_recover_from_errors() {
        let dir = tempfile::tempdir().unwrap();
        let authorized = dir.path().join("authorized");
        std::fs::create_dir(&authorized).unwrap();
        let cert = authorized.join("client.crt");
        std::fs::write(&cert, "broken certificate").unwrap();
        let store = RwLock::new(AuthStore::default());
        let mut diagnostics = ReloadDiagnostics {
            warnings: Vec::new(),
            failure: None,
        };

        let first = diagnostics.reload(&store, &authorized);
        assert_eq!(first.len(), 1);
        assert!(first[0].contains("ignoring authorization"));
        assert_eq!(
            diagnostics.reload(&store, &authorized),
            Vec::<String>::new()
        );
        std::fs::remove_file(&cert).unwrap();
        assert_eq!(
            diagnostics.reload(&store, &authorized),
            Vec::<String>::new()
        );
        std::fs::write(&cert, "broken certificate").unwrap();
        assert_eq!(diagnostics.reload(&store, &authorized), first);

        // A file cannot be listed as an authorization directory, even as root.
        let saved = dir.path().join("saved");
        std::fs::rename(&authorized, &saved).unwrap();
        std::fs::write(&authorized, "not a directory").unwrap();
        let failure = diagnostics.reload(&store, &authorized);
        assert_eq!(failure.len(), 1);
        assert!(failure[0].contains("keeping previous authorizations"));
        assert_eq!(
            diagnostics.reload(&store, &authorized),
            Vec::<String>::new()
        );
        std::fs::remove_file(&authorized).unwrap();
        std::fs::rename(saved, &authorized).unwrap();
        assert_eq!(
            diagnostics.reload(&store, &authorized),
            ["qsh-server: authorization reload recovered"]
        );
        assert_eq!(
            diagnostics.reload(&store, &authorized),
            Vec::<String>::new()
        );
    }

    #[test]
    fn reload_skips_a_busy_directory_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let authorized = dir.path().join("authorized");
        std::fs::create_dir(&authorized).unwrap();
        let (pem, _) = crypto::generate_identity("client", &["client".into()], 30).unwrap();
        let fingerprint = Fingerprint::of_cert(&crypto::cert_from_pem(&pem).unwrap()).unwrap();
        std::fs::write(authorized.join("client.crt"), &pem).unwrap();
        std::fs::write(
            authorized.join("client.toml"),
            format!("user = \"guest\"\nkey_fingerprint = \"{fingerprint}\"\n"),
        )
        .unwrap();
        let store = RwLock::new(AuthStore::load(&authorized).unwrap());
        let mut diagnostics = ReloadDiagnostics {
            warnings: Vec::new(),
            failure: None,
        };

        // A management command holds the lock while it revokes the key.
        let writer = AuthStore::lock_directory(&authorized).unwrap();
        std::fs::remove_file(authorized.join("client.crt")).unwrap();
        assert_eq!(
            diagnostics.reload(&store, &authorized),
            Vec::<String>::new()
        );
        assert!(crate::sync::read(&store).lookup(&fingerprint).is_some());

        drop(writer);
        assert_eq!(
            diagnostics.reload(&store, &authorized),
            Vec::<String>::new()
        );
        assert!(crate::sync::read(&store).lookup(&fingerprint).is_none());
    }

    #[test]
    fn reload_replaces_an_active_key_with_a_fail_closed_duplicate_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let authorized = dir.path();
        let (pem, _) = crypto::generate_identity("client", &["client".into()], 30).unwrap();
        let fingerprint = Fingerprint::of_cert(&crypto::cert_from_pem(&pem).unwrap()).unwrap();
        let policy = format!("user = \"guest\"\nkey_fingerprint = \"{fingerprint}\"\n");
        std::fs::write(authorized.join("alpha.crt"), &pem).unwrap();
        std::fs::write(authorized.join("alpha.toml"), &policy).unwrap();
        let store = RwLock::new(AuthStore::load(authorized).unwrap());
        assert!(crate::sync::read(&store).lookup(&fingerprint).is_some());

        std::fs::copy(authorized.join("alpha.crt"), authorized.join("beta.crt")).unwrap();
        std::fs::copy(authorized.join("alpha.toml"), authorized.join("beta.toml")).unwrap();
        let mut diagnostics = ReloadDiagnostics {
            warnings: Vec::new(),
            failure: None,
        };
        let messages = diagnostics.reload(&store, authorized);

        assert!(messages
            .iter()
            .any(|message| message.contains("refusing duplicate authorizations")));
        assert!(crate::sync::read(&store).lookup(&fingerprint).is_none());
    }

    #[tokio::test]
    async fn rejection_counts_are_reported_without_another_connection() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().unwrap();
        let counters = Arc::new(AdmissionCounters::default());
        let refresher = spawn_store_refresher(
            Arc::new(RwLock::new(AuthStore::default())),
            dir.path().to_owned(),
            Vec::new(),
            Arc::clone(&counters),
            Diagnostics::with_writer(std::io::sink()).unwrap(),
        );
        counters.rejected.store(12, Ordering::Relaxed);
        counters.unauthenticated.store(3, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(5), async {
            while counters.rejected.load(Ordering::Relaxed) != 0
                || counters.unauthenticated.load(Ordering::Relaxed) != 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timer did not report the counters without traffic");
        refresher.abort();
        let _ = refresher.await;
    }

    #[test]
    fn shell_can_be_forbidden_while_exec_is_allowed() {
        let e = entry(AuthMeta {
            user: "alice".into(),
            allow_shell: false,
            allow_exec: true,
            allowed_commands: vec!["rsync".into()],
            key_fingerprint: None,
            expires_at_unix: None,
            kill_session_processes: false,
        });
        assert!(authorize_request(&e, &request(None), 0).is_err());
        assert!(authorize_request(&e, &request(Some(&["rsync", "--server"])), 0).is_ok());
        assert!(authorize_request(&e, &request(Some(&["sh"])), 0).is_err());
    }

    #[test]
    fn exec_can_be_forbidden_while_shell_is_allowed() {
        let e = entry(AuthMeta {
            user: "alice".into(),
            allow_shell: true,
            allow_exec: false,
            allowed_commands: vec![],
            key_fingerprint: None,
            expires_at_unix: None,
            kill_session_processes: false,
        });
        assert!(authorize_request(&e, &request(None), 0).is_ok());
        assert!(authorize_request(&e, &request(Some(&["ls"])), 0).is_err());
    }

    #[test]
    fn version_mismatch_is_rejected() {
        let e = entry(AuthMeta {
            user: "alice".into(),
            ..Default::default()
        });
        let mut req = request(Some(&["ls"]));
        req.version = PROTOCOL_VERSION + 1;
        assert!(authorize_request(&e, &req, 0).is_err());
    }

    #[test]
    fn empty_command_is_rejected() {
        let e = entry(AuthMeta {
            user: "alice".into(),
            ..Default::default()
        });
        assert!(authorize_request(&e, &request(Some(&[])), 0).is_err());
    }

    #[test]
    fn changing_cgroup_policy_ends_an_existing_session() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, _) = crypto::generate_identity("client", &["client".into()], 30).unwrap();
        std::fs::write(dir.path().join("client.crt"), &pem).unwrap();
        let fingerprint = Fingerprint::of_cert(&crypto::cert_from_pem(&pem).unwrap()).unwrap();
        let mut meta = AuthMeta {
            user: "guest".into(),
            key_fingerprint: Some(fingerprint.to_string()),
            ..Default::default()
        };
        let policy = dir.path().join("client.toml");
        std::fs::write(&policy, toml::to_string(&meta).unwrap()).unwrap();
        let store = Arc::new(RwLock::new(AuthStore::load(dir.path()).unwrap()));
        let live = LiveAuthorization {
            store: Arc::clone(&store),
            fingerprint,
            grant: RequestGrant::Exec("true".into()),
            authorized_user: "guest".into(),
            restricted: false,
        };
        assert_eq!(standing(&live), Standing::Allowed);

        meta.kill_session_processes = true;
        std::fs::write(&policy, toml::to_string(&meta).unwrap()).unwrap();
        *crate::sync::write(&store) = AuthStore::load(dir.path()).unwrap();
        assert_eq!(
            standing(&live),
            Standing::Narrowed(Narrowed {
                key: "client".into(),
                why: "its session cleanup policy changed".into(),
            })
        );
    }

    #[test]
    fn a_narrowed_policy_names_what_it_took_away() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, _) = crypto::generate_identity("client", &["client".into()], 30).unwrap();
        std::fs::write(dir.path().join("client.crt"), &pem).unwrap();
        let fingerprint = Fingerprint::of_cert(&crypto::cert_from_pem(&pem).unwrap()).unwrap();
        let policy = dir.path().join("client.toml");
        let store = Arc::new(RwLock::new(AuthStore::default()));
        let live = |grant| LiveAuthorization {
            store: Arc::clone(&store),
            fingerprint,
            grant,
            authorized_user: "guest".into(),
            restricted: false,
        };
        let why = |meta: &AuthMeta, grant| {
            std::fs::write(&policy, toml::to_string(meta).unwrap()).unwrap();
            *crate::sync::write(&store) = AuthStore::load(dir.path()).unwrap();
            match standing(&live(grant)) {
                Standing::Narrowed(narrowed) => {
                    assert_eq!(narrowed.key, "client");
                    Some(narrowed.why)
                }
                Standing::Allowed => None,
                Standing::Withdrawn => panic!("the key is still authorized"),
            }
        };
        let base = AuthMeta {
            user: "guest".into(),
            key_fingerprint: Some(fingerprint.to_string()),
            ..Default::default()
        };
        let exec = || RequestGrant::Exec("rsync".into());

        assert_eq!(why(&base, RequestGrant::Shell), None);
        assert_eq!(why(&base, exec()), None);
        let no_shell = AuthMeta {
            allow_shell: false,
            ..base.clone()
        };
        assert_eq!(
            why(&no_shell, RequestGrant::Shell).unwrap(),
            "login shells are no longer allowed"
        );
        assert_eq!(why(&no_shell, exec()), None);
        let no_exec = AuthMeta {
            allow_exec: false,
            ..base.clone()
        };
        assert_eq!(
            why(&no_exec, exec()).unwrap(),
            "commands are no longer allowed"
        );
        let only_tar = AuthMeta {
            allowed_commands: vec!["tar".into()],
            ..base.clone()
        };
        assert_eq!(
            why(&only_tar, exec()).unwrap(),
            "`rsync` is no longer an allowed command"
        );
        let only_rsync = AuthMeta {
            allowed_commands: vec!["rsync".into()],
            ..base.clone()
        };
        assert_eq!(why(&only_rsync, exec()), None);
        let other_user = AuthMeta {
            user: "admin".into(),
            ..base.clone()
        };
        assert_eq!(
            why(&other_user, exec()).unwrap(),
            "it now logs in as `admin`, not `guest`"
        );

        std::fs::remove_file(&policy).unwrap();
        std::fs::remove_file(dir.path().join("client.crt")).unwrap();
        *crate::sync::write(&store) = AuthStore::load(dir.path()).unwrap();
        assert_eq!(standing(&live(exec())), Standing::Withdrawn);
    }

    /// Start a job that ignores the polite signals, in its own process group.
    ///
    /// It blocks on a shell builtin rather than on `sleep`, so the group has
    /// exactly one member: a grandchild would be reparented to init on death,
    /// and whether init reaps it promptly is not something a test can rely on.
    async fn stubborn_job() -> (tokio::process::Child, u32, tokio::process::ChildStdin) {
        let mut cmd = tokio::process::Command::new("sh");
        // It announces itself once the traps are installed, so the test can
        // wait for that rather than guessing at a sleep that a loaded machine
        // would outrun.
        cmd.arg("-c")
            .arg("trap '' HUP TERM; echo ready; read line")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        // SAFETY: setsid is async-signal-safe; mirrors what child::spawn does.
        #[allow(unsafe_code, reason = "the test needs its own process group")]
        unsafe {
            cmd.as_std_mut().pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        let pid = child.id().unwrap();
        // The caller keeps stdin open, which is what keeps the shell blocked.
        let stdin = child.stdin.take().unwrap();

        let mut stdout = child.stdout.take().unwrap();
        let mut ready = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(10), stdout.read_exact(&mut ready))
            .await
            .expect("the test job never started")
            .expect("the test job never reported readiness");
        (child, pid, stdin)
    }

    #[tokio::test]
    async fn a_cancelled_terminate_still_kills_the_group() {
        let (mut child, pid, _stdin) = stubborn_job().await;
        assert!(child::process_group_alive(pid));

        // Cancel the guard mid-escalation, exactly as a daemon shutdown would.
        let task = tokio::spawn(async move {
            ProcessGroupGuard::new(Some(pid)).terminate().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        task.abort();
        let _ = task.await;

        // `Drop` must have delivered SIGKILL even though the escalation never
        // finished, because the guard stayed armed across the awaits.
        tokio::time::timeout(Duration::from_secs(5), wait_for_leader_exit(Some(pid)))
            .await
            .expect("a job ignoring HUP and TERM survived a cancelled terminate")
            .unwrap();
        let _ = child.wait().await;
        assert!(!child::process_group_alive(pid));
    }

    #[tokio::test]
    async fn a_start_cancelled_before_the_session_takes_it_kills_the_child() {
        let (started, pid) = tokio::sync::oneshot::channel();
        // Cancelled while it still holds the spawn, as a daemon shutdown
        // cancels a session whose exec is pending.
        let task = tokio::spawn(async move {
            let user = child::current_user().unwrap();
            let identity = child::prepare_identity(&user).unwrap();
            let req = request(Some(&["sleep", "30"]));
            let (spawned, _guard, _exec) = spawn_guarded(&user, &req, identity, None).unwrap();
            started.send(spawned.child.id().unwrap()).unwrap();
            std::future::pending::<()>().await;
        });
        let pid = pid.await.unwrap();
        assert!(child::process_group_alive(pid));
        task.abort();
        let _ = task.await;

        // Tokio's orphan queue reaps the killed leader.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while child::process_group_alive(pid) {
            if tokio::time::Instant::now() >= deadline {
                child::signal_process_group(pid, libc::SIGKILL);
                panic!("a cancelled session start left its child running");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    #[tokio::test]
    async fn terminate_escalates_to_kill_when_signals_are_ignored() {
        let (mut child, pid, _stdin) = stubborn_job().await;
        let mut guard = ProcessGroupGuard::new(Some(pid));
        let started = tokio::time::Instant::now();
        guard.terminate().await.unwrap();
        let _ = child.wait().await;
        assert!(!child::process_group_alive(pid));
        // It should have taken both grace periods to get there.
        assert!(started.elapsed() >= TERMINATE_GRACE * 2);
    }

    #[tokio::test]
    async fn terminate_gives_descendants_each_signal_grace_after_the_leader_exits() {
        // The leader exits on HUP. Its descendant must still get time to
        // clean up for either HUP or TERM, even though the leader is gone.
        // Read on inherited stdin: an external sleeping child could be forked
        // after readiness and miss HUP, delaying the shell trap until its exit.
        for traps in [
            "trap \"sleep 0.3; echo cleaned; exit 0\" HUP;",
            "trap \"\" HUP; trap \"echo cleaned; exit 0\" TERM;",
        ] {
            let mut cmd = tokio::process::Command::new("sh");
            cmd.arg("-c").arg(format!(
                "exec 3<&0; trap 'exit 0' HUP; \
             sh -c '{traps} echo child-ready; read line' <&3 & \
             echo parent-ready; read line",
            ));
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            // SAFETY: signal and setsid are async-signal-safe in this child.
            #[allow(unsafe_code, reason = "the test needs its own process group")]
            unsafe {
                cmd.as_std_mut().pre_exec(|| {
                    // Noninteractive shells preserve an inherited ignored HUP.
                    // Restore the default so both test traps can be installed.
                    if libc::signal(libc::SIGHUP, libc::SIG_DFL) == libc::SIG_ERR {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = cmd.spawn().unwrap();
            let pid = child.id().unwrap();
            let _stdin = child.stdin.take().unwrap();
            let mut stdout = child.stdout.take().unwrap();
            let mut output = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), async {
                while !output
                    .windows(b"parent-ready".len())
                    .any(|w| w == b"parent-ready")
                    || !output
                        .windows(b"child-ready".len())
                        .any(|w| w == b"child-ready")
                {
                    let mut buf = [0u8; 64];
                    let n = stdout.read(&mut buf).await.unwrap();
                    assert!(n > 0, "the test job closed stdout before it was ready");
                    output.extend_from_slice(&buf[..n]);
                }
            })
            .await
            .expect("the test job did not become ready");

            let mut guard = ProcessGroupGuard::new(Some(pid));
            let started = tokio::time::Instant::now();
            guard.terminate().await.unwrap();
            assert!(
                child.wait().await.unwrap().success(),
                "the leader did not exit on HUP"
            );
            tokio::time::timeout(Duration::from_secs(5), stdout.read_to_end(&mut output))
                .await
                .expect("the process group kept stdout open")
                .unwrap();
            assert!(
                output.windows(b"cleaned".len()).any(|w| w == b"cleaned"),
                "the descendant got no signal cleanup time ({traps}): {}",
                String::from_utf8_lossy(&output)
            );
            assert!(started.elapsed() >= TERMINATE_GRACE);
        }
    }

    #[test]
    fn an_expired_authorization_is_refused() {
        let e = entry(AuthMeta {
            user: "alice".into(),
            expires_at_unix: Some(1_000),
            ..Default::default()
        });
        assert!(authorize_request(&e, &request(Some(&["ls"])), 999).is_ok());
        let err = authorize_request(&e, &request(Some(&["ls"])), 1_001).unwrap_err();
        assert!(err.to_string().contains("expired"), "{err}");
        // A shell is refused for the same reason, not just exec.
        assert!(authorize_request(&e, &request(None), 1_001).is_err());
    }

    #[tokio::test]
    async fn pump_cutoff_reports_idle_read_without_losing_queued_output() {
        let (mut source, reader) = tokio::io::duplex(64);
        let (tx, mut rx) = mpsc::channel(1);
        let mut pump = spawn_pump(reader, tx, Frame::Stdout);
        source.write_all(b"hello").await.unwrap();
        assert!(matches!(rx.recv().await, Some(Frame::Stdout(data)) if data == b"hello"));
        pump.cancel.take().unwrap().send(()).unwrap();
        assert_eq!(pump.task.await.unwrap(), PumpEnd::CutoffIdle);
    }

    #[tokio::test]
    async fn pump_cutoff_reports_a_chunk_parked_on_a_full_channel() {
        let (mut source, reader) = tokio::io::duplex(1);
        let (tx, _rx) = mpsc::channel(1);
        tx.send(Frame::Started).await.unwrap();
        let mut pump = spawn_pump(reader, tx, Frame::Stdout);
        // With a one-byte pipe, writing the second byte proves the pump read
        // the first and reached its send to the already-full channel.
        source.write_all(b"ab").await.unwrap();
        pump.cancel.take().unwrap().send(()).unwrap();
        assert_eq!(pump.task.await.unwrap(), PumpEnd::CutoffPending);
    }

    #[tokio::test]
    async fn a_backlog_behind_a_slow_client_is_not_a_quiet_terminal() {
        let (mut source, reader) = tokio::io::duplex(1);
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(Frame::Started).await.unwrap();
        let mut pump = spawn_pump(reader, tx, Frame::Stdout);
        // As above: the pump holds `a` and waits on the full channel, and `b`
        // is buffered behind it. The client then stalls past the quiet gap.
        source.write_all(b"ab").await.unwrap();
        pump.leader_exited.take().unwrap().send(()).unwrap();
        tokio::time::sleep(PTY_QUIET * 3).await;
        assert!(matches!(rx.recv().await, Some(Frame::Started)));
        assert!(matches!(rx.recv().await, Some(Frame::Stdout(data)) if data == b"a"));
        assert!(matches!(rx.recv().await, Some(Frame::Stdout(data)) if data == b"b"));
        assert_eq!(pump.task.await.unwrap(), PumpEnd::CutoffIdle);
    }

    #[tokio::test]
    async fn a_terminal_held_open_does_not_hold_up_the_end_of_the_session() {
        // A background job keeps the PTY open, so its reader never sees EOF.
        let terminal = nix::pty::openpty(None, None).unwrap();
        let (_job, reader) = tokio::io::duplex(64);
        let (tx, _rx) = mpsc::channel(1);
        let mut pumps = vec![spawn_pump(reader, tx, Frame::Stdout)];
        let begin = std::time::Instant::now();
        assert!(matches!(
            drain(&mut pumps, Some(&terminal.master)).await,
            Drained::Fully
        ));
        assert!(begin.elapsed() < DRAIN_GRACE / 2, "{:?}", begin.elapsed());
    }

    #[tokio::test]
    async fn output_left_at_the_drain_deadline_fails_only_a_session_alone_on_the_terminal() {
        async fn parked_at_the_deadline(held: bool) -> Drained {
            let nix::pty::OpenptyResult { master, slave } = nix::pty::openpty(None, None).unwrap();
            let holder = held.then_some(slave);
            let (mut source, reader) = tokio::io::duplex(1);
            let (tx, _rx) = mpsc::channel(1);
            tx.send(Frame::Started).await.unwrap();
            let mut pumps = vec![spawn_pump(reader, tx, Frame::Stdout)];
            // As above: the pump holds `a` on the full channel, which nobody
            // reads, until the deadline makes it drop it.
            source.write_all(b"ab").await.unwrap();
            let drained = drain(&mut pumps, Some(&master)).await;
            drop(holder);
            drained
        }
        let (held, alone) =
            tokio::join!(parked_at_the_deadline(true), parked_at_the_deadline(false));
        // Another process has the terminal open and writes nothing. The chunk
        // is dropped and the session does not fail, whoever wrote it: a job
        // that outwrites the path looks just like this, and so does the
        // leader's own last output behind a client that stopped reading.
        assert!(matches!(held, Drained::Fully));
        // With nobody else on the terminal the chunk was the session's own.
        assert!(matches!(alone, Drained::Incomplete(_)));
    }

    #[tokio::test]
    async fn pump_preserves_eof_and_receiver_loss_results() {
        let (tx, _rx) = mpsc::channel(1);
        let pump = spawn_pump(tokio::io::empty(), tx, Frame::Stdout);
        assert_eq!(pump.task.await.unwrap(), PumpEnd::Eof);

        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let pump = spawn_pump(&b"output"[..], tx, Frame::Stdout);
        assert_eq!(pump.task.await.unwrap(), PumpEnd::ClientGone);
    }

    /// One IPv6 host was as many sources as it had addresses, so eight
    /// addresses from its /64 filled the handshake budget (threat model,
    /// actor 1: "at most 4 from one source").
    #[test]
    fn an_ipv6_network_is_one_handshake_source() {
        let limiter = Arc::new(PerSourceHandshakes::default());
        let address = |text: &str| text.parse::<std::net::IpAddr>().unwrap();

        let held: Vec<_> = (0..MAX_HANDSHAKES_PER_SOURCE)
            .map(|host| {
                limiter
                    .try_acquire(address(&format!("2001:db8:0:1::{host:x}")))
                    .expect("within the per-source cap")
            })
            .collect();
        assert!(
            limiter
                .try_acquire(address("2001:db8:0:1:ffff:ffff:ffff:ffff"))
                .is_none(),
            "another address of the same /64 got past the cap"
        );
        let neighbour = limiter.try_acquire(address("2001:db8:0:2::1"));
        assert!(neighbour.is_some(), "the next /64 is a different source");

        // IPv4 clients of a dual-stack socket all sit in one /64, and must
        // still be told apart, and counted with their plain IPv4 form.
        let mapped: Vec<_> = (0..MAX_HANDSHAKES_PER_SOURCE)
            .map(|_| limiter.try_acquire(address("::ffff:203.0.113.7")).unwrap())
            .collect();
        assert!(limiter.try_acquire(address("203.0.113.7")).is_none());
        assert!(limiter.try_acquire(address("::ffff:203.0.113.8")).is_some());

        drop((held, neighbour, mapped));
        assert!(crate::sync::mutex(&limiter.in_flight).is_empty());
    }

    #[test]
    fn a_source_cannot_take_more_than_its_share_of_handshakes() {
        let limiter = Arc::new(PerSourceHandshakes::default());
        let one: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let two: std::net::IpAddr = "203.0.113.8".parse().unwrap();

        let held: Vec<_> = (0..MAX_HANDSHAKES_PER_SOURCE)
            .map(|_| limiter.try_acquire(one).expect("within the per-source cap"))
            .collect();
        assert!(
            limiter.try_acquire(one).is_none(),
            "one address got past its cap"
        );
        // Which is the whole point: the next address is unaffected.
        let other = limiter.try_acquire(two).expect("a different source");

        drop(held);
        assert!(
            limiter.try_acquire(one).is_some(),
            "slots were not released when the handshakes ended"
        );
        drop(other);
        // Nothing is remembered once the attempts are over, so there is no
        // table to grow and nothing to expire.
        assert!(crate::sync::mutex(&limiter.in_flight).is_empty());
    }

    /// Whether a port is root's alone is the kernel's setting, not the number
    /// 1024: Docker sets it to 0 in a container, and then any account there
    /// can bind 303 (security review 2026-12-03, D4; threat model, actor 4).
    #[test]
    fn a_port_any_account_can_bind_is_named_at_start() {
        assert_eq!(shared_port_warning(303, 1024), None);
        assert_eq!(shared_port_warning(1023, 1024), None);
        for (port, from) in [(303, 0), (303, 303), (1024, 1024), (2222, 1024)] {
            let warning = shared_port_warning(port, from).unwrap();
            assert!(
                warning.contains(&format!("port {port} is not reserved for root"))
                    && warning.contains(&format!("ip_unprivileged_port_start is {from}")),
                "{warning}"
            );
        }
        // What this host says, whatever it is, decides for a real port.
        let from = unprivileged_port_start();
        assert!(shared_port_warning(from, from).is_some());
        if let Some(below) = from.checked_sub(1) {
            assert_eq!(shared_port_warning(below, from), None);
        }
    }

    /// quinn's `bloom` feature made the server hand every peer, key or no
    /// key, tokens (`NEW_TOKEN`) with which later first packets counted as
    /// coming from a proven address. A forged packet carrying one held a
    /// handshake slot of that address and had the whole handshake flight sent
    /// there (security review 2026-12-03, S4; threat model, actor 1: "address
    /// validation (retry) before work is done").
    #[tokio::test]
    async fn a_returning_address_proves_itself_again() {
        use rustls::pki_types::pem::PemObject as _;

        let (cert, key) = crypto::generate_identity("server", &["server".into()], 30).unwrap();
        let identity = crypto::Identity {
            cert: crypto::cert_from_pem(&cert).unwrap(),
            key: rustls::pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        };
        let store = Arc::new(RwLock::new(AuthStore::default()));
        let server = quinn::Endpoint::server(
            server_config(&identity, &ServerConfig::default(), store).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let address = server.local_addr().unwrap();

        // A peer without a key, on one endpoint: quinn keeps the tokens a
        // server sends there and presents one on the next connection.
        let pin = crypto::PinnedServerVerifier::new(identity.fingerprint().unwrap());
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(crypto::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(pin)
            .with_no_client_auth();
        tls.alpn_protocols = vec![crate::proto::ALPN.to_vec()];
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            crypto::quic_client_config(tls).unwrap(),
        )));

        let attempts = async {
            for attempt in 1..=2 {
                let connecting = client.connect(address, "qsh").unwrap();
                let serving = async {
                    let mut retries = 0;
                    let proven = loop {
                        let incoming = server.accept().await.unwrap();
                        if incoming.remote_address_validated() {
                            break incoming;
                        }
                        retries += 1;
                        incoming.retry().unwrap();
                    };
                    assert!(
                        retries > 0,
                        "attempt {attempt} was taken as proven on its first packet"
                    );
                    // The handshake fails: the peer has no certificate. What
                    // the server sends with its own flight has gone out.
                    assert!(proven.await.is_err());
                };
                let (connected, ()) = tokio::join!(connecting, serving);
                // The client's side of the handshake ends first, so it holds
                // a connection until the server's refusal arrives.
                let connection = connected.unwrap();
                connection.closed().await;
                assert_eq!(
                    connection.stats().frame_rx.new_token,
                    0,
                    "attempt {attempt}: the server handed out address-validation tokens"
                );
            }
        };
        tokio::time::timeout(Duration::from_secs(30), attempts)
            .await
            .unwrap();
    }
}
