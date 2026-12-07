//! Network Time Security (RFC 8915): a second trusted-time source for the
//! anti-rollback start floor and horizon, next to Roughtime.
//!
//! One query is one authenticated NTPv4 exchange. Keys and cookies come from
//! an NTS-KE handshake (TLS 1.3, ALPN `ntske/1`, the server authenticated by
//! its WebPKI certificate) and are kept per server, so a handshake is only
//! needed when the cookies run out or an exchange fails. There is no clock
//! discipline: each answer becomes one bounded [`Reading`], like a Roughtime
//! response, and goes into the same quorum.
//!
//! **Why the bounds hold.** The response is authenticated with the S2C key,
//! which only the NTS-KE peer knows, and echoes our fresh random Unique
//! Identifier and our random transmit timestamp (its origin timestamp). So the
//! server stamped its transmit timestamp `T3` after it received this request,
//! and we received the answer after that: the transmit event lies between
//! our send and our receipt. An honest server's clock is within its
//! synchronisation distance `λ = root_delay / 2 + root_dispersion` of the
//! true time, which the response reports. So the true time at that event is
//! in `[T3 - λ, T3 + λ]`, and
//!
//! - `earliest = T3 - λ` is no later than the true time at our receipt, and
//! - `latest = T3 + λ` is no earlier than the true time at our send,
//!
//! the same two facts the Roughtime argument in `anti_rollback` rests on. The
//! radius also adds half the round trip on the guest's monotonic clock and a
//! fixed margin; both only widen it. A host that inflates the round trip only
//! gets the reading dropped (`MAX_RADIUS`): a liveness cost, not a safety one.
//! A dishonest server can report anything; it counts as one liar towards the
//! quorum, like a lying Roughtime server.
//!
//! **Trust difference from Roughtime.** Roughtime pins each server's key.
//! NTS authenticates servers through the WebPKI: a CA that misissues a
//! certificate for a listed host, together with a host that intercepts the
//! guest's traffic, turns that server into a liar.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes_siv::aead::{Aead, KeyInit, Payload};
use aes_siv::{Aes128SivAead, Nonce};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::roughtime::Reading;

/// NTS-KE's TCP port.
pub const KE_PORT: u16 = 4460;
/// NTP's UDP port, unless NTS-KE names another.
pub const NTP_PORT: u16 = 123;
/// `Reading::version` of an NTS reading ("NTS4"), to tell it from Roughtime's.
pub const VERSION_NTS: u32 = 0x4e54_5334;

const ALPN: &[u8] = b"ntske/1";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";
const PROTOCOL_NTPV4: u16 = 0;
const AEAD_AES_SIV_CMAC_256: u16 = 15;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 16;
/// Seconds between the NTP epoch (1900) and the Unix epoch.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
/// Added to every radius, seconds: covers rounding and timestamping slack.
const MARGIN_SECS: f64 = 1.0;
/// Cookies kept per server at most.
const MAX_COOKIES: usize = 8;

// NTS-KE record types (RFC 8915 section 4).
const REC_END: u16 = 0;
const REC_NEXT_PROTOCOL: u16 = 1;
const REC_ERROR: u16 = 2;
const REC_WARNING: u16 = 3;
const REC_AEAD: u16 = 4;
const REC_NEW_COOKIE: u16 = 5;
const REC_SERVER: u16 = 6;
const REC_PORT: u16 = 7;
const CRITICAL: u16 = 0x8000;

// NTP extension field types (RFC 8915 section 5.7).
const EF_UNIQUE_ID: u16 = 0x0104;
const EF_COOKIE: u16 = 0x0204;
const EF_AUTHENTICATOR: u16 = 0x0404;

/// Five public NTS servers run by different operators, each answering
/// NTS-KE and authenticated NTPv4 in December 2026: Cloudflare, Netnod
/// (Sweden), PTB (Germany's national metrology institute), SIDN Labs
/// (TimeNL) and NIC.br.
pub const DEFAULT_SERVERS: [&str; 5] = [
    "time.cloudflare.com",
    "nts.netnod.se",
    "ptbtime1.ptb.de",
    "nts.time.nl",
    "a.st1.ntp.br",
];

/// An NTS-KE server: `host` or `host:port` (default 4460).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub host: String,
    pub port: u16,
}

impl Server {
    /// `host:port`, for labels and logs.
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !h.starts_with(['.', '-'])
        && !h.ends_with(['.', '-'])
}

impl FromStr for Server {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| format!("{s:?}: bad port"))?,
            ),
            None => (s, KE_PORT),
        };
        if !valid_host(host) {
            return Err(format!("{s:?}: expected host or host:port"));
        }
        Ok(Server {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

pub fn default_servers() -> Vec<Server> {
    DEFAULT_SERVERS
        .iter()
        .map(|s| s.parse().expect("static server"))
        .collect()
}

/// Refuses a list in which one server could count twice towards a quorum.
pub fn check_distinct(servers: &[Server]) -> Result<(), String> {
    for (i, a) in servers.iter().enumerate() {
        if servers[..i].iter().any(|b| b.host == a.host) {
            return Err(format!("NTS server {} is listed twice", a.host));
        }
    }
    Ok(())
}

/// Keys and cookies from one NTS-KE handshake.
struct Session {
    c2s: [u8; KEY_LEN],
    s2c: [u8; KEY_LEN],
    cookies: Vec<Vec<u8>>,
    ntp_host: String,
    ntp_port: u16,
}

/// An NTS client: CA roots and the sessions it holds per server.
pub struct Client {
    tls: Arc<ClientConfig>,
    sessions: Mutex<HashMap<String, Session>>,
    rng: SystemRandom,
}

impl Default for Client {
    fn default() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(roots)
    }
}

impl Client {
    /// A client trusting `roots` for NTS-KE (tests use their own CA).
    pub fn with_roots(roots: RootCertStore) -> Self {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 is supported")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        Self {
            tls: Arc::new(tls),
            sessions: Mutex::default(),
            rng: SystemRandom::new(),
        }
    }

    /// One authenticated reading from `server` and the exchange's round
    /// trip. Reuses the server's session while it has cookies; any failure
    /// drops it, so the next query starts with a fresh handshake.
    pub fn query(&self, server: &Server, timeout: Duration) -> Result<(Reading, Duration), String> {
        let key = server.address();
        let cached = self
            .sessions
            .lock()
            .expect("lock poisoned")
            .remove(&key)
            .filter(|s| !s.cookies.is_empty());
        let mut session = match cached {
            Some(s) => s,
            None => self.key_exchange(server, timeout)?,
        };
        let r = self.exchange(&mut session, timeout)?;
        if !session.cookies.is_empty() {
            self.sessions
                .lock()
                .expect("lock poisoned")
                .insert(key, session);
        }
        Ok(r)
    }

    fn random<const N: usize>(&self) -> Result<[u8; N], String> {
        let mut b = [0u8; N];
        self.rng.fill(&mut b).map_err(|_| "no randomness")?;
        Ok(b)
    }

    fn key_exchange(&self, server: &Server, timeout: Duration) -> Result<Session, String> {
        let name = ServerName::try_from(server.host.clone())
            .map_err(|e| format!("{}: {e}", server.host))?;
        let conn = ClientConnection::new(self.tls.clone(), name)
            .map_err(|e| format!("{}: {e}", server.host))?;
        let tcp = connect(&server.host, server.port, timeout)
            .map_err(|e| format!("{}: NTS-KE connect: {e}", server.address()))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let mut req = Vec::new();
        put_record(
            &mut req,
            REC_NEXT_PROTOCOL,
            true,
            &PROTOCOL_NTPV4.to_be_bytes(),
        );
        put_record(
            &mut req,
            REC_AEAD,
            true,
            &AEAD_AES_SIV_CMAC_256.to_be_bytes(),
        );
        put_record(&mut req, REC_END, true, &[]);
        tls.write_all(&req)
            .and_then(|_| tls.flush())
            .map_err(|e| format!("{}: NTS-KE: {e}", server.address()))?;
        if tls.conn.alpn_protocol() != Some(ALPN) {
            return Err(format!(
                "{}: NTS-KE: server did not agree to ntske/1",
                server.address()
            ));
        }
        let resp =
            read_records(&mut tls).map_err(|e| format!("{}: NTS-KE: {e}", server.address()))?;
        let ke =
            parse_ke_response(&resp).map_err(|e| format!("{}: NTS-KE: {e}", server.address()))?;

        let mut c2s = [0u8; KEY_LEN];
        let mut s2c = [0u8; KEY_LEN];
        export(&tls.conn, &mut c2s, 0).map_err(|e| format!("{}: {e}", server.address()))?;
        export(&tls.conn, &mut s2c, 1).map_err(|e| format!("{}: {e}", server.address()))?;
        tls.conn.send_close_notify();
        let _ = tls.flush();
        Ok(Session {
            c2s,
            s2c,
            cookies: ke.cookies,
            ntp_host: ke.server.unwrap_or_else(|| server.host.clone()),
            ntp_port: ke.port.unwrap_or(NTP_PORT),
        })
    }

    fn exchange(&self, s: &mut Session, timeout: Duration) -> Result<(Reading, Duration), String> {
        let where_ = format!("{}:{}", s.ntp_host, s.ntp_port);
        let cookie = s.cookies.pop().ok_or("no cookie")?;
        let transmit: [u8; 8] = self.random()?;
        let uid: [u8; 32] = self.random()?;
        let nonce: [u8; NONCE_LEN] = self.random()?;
        let packet = build_request(&s.c2s, &transmit, &uid, &cookie, &nonce)?;

        let addrs: Vec<SocketAddr> = (s.ntp_host.as_str(), s.ntp_port)
            .to_socket_addrs()
            .map_err(|e| format!("{where_}: {e}"))?
            .collect();
        let mut last = format!("{where_}: no address");
        for addr in addrs {
            let attempt = (|| -> io::Result<(Vec<u8>, Duration)> {
                let bind = if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let sock = UdpSocket::bind(bind)?;
                sock.connect(addr)?;
                sock.set_read_timeout(Some(timeout))?;
                let sent = Instant::now();
                sock.send(&packet)?;
                let mut buf = vec![0u8; 2048];
                let n = sock.recv(&mut buf)?;
                buf.truncate(n);
                Ok((buf, sent.elapsed()))
            })();
            match attempt {
                Ok((resp, rtt)) => {
                    let v = verify_response(&resp, &s.s2c, &transmit, &uid)
                        .map_err(|e| format!("{where_}: {e}"))?;
                    let reading = v.reading(rtt);
                    for c in v.cookies {
                        if s.cookies.len() < MAX_COOKIES {
                            s.cookies.push(c);
                        }
                    }
                    return Ok((reading, rtt));
                }
                Err(e) => last = format!("{where_}: {e}"),
            }
        }
        Err(last)
    }
}

fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// RFC 8915 section 5.1: the exporter context is the protocol and AEAD ids
/// and 0 for client-to-server, 1 for server-to-client.
fn export(conn: &impl ExportKeys, out: &mut [u8; KEY_LEN], direction: u8) -> Result<(), String> {
    let mut ctx = Vec::with_capacity(5);
    ctx.extend(PROTOCOL_NTPV4.to_be_bytes());
    ctx.extend(AEAD_AES_SIV_CMAC_256.to_be_bytes());
    ctx.push(direction);
    conn.export(out, &ctx)
}

/// Keying material export, for client and (in tests) server connections.
trait ExportKeys {
    fn export(&self, out: &mut [u8], ctx: &[u8]) -> Result<(), String>;
}

impl ExportKeys for ClientConnection {
    fn export(&self, out: &mut [u8], ctx: &[u8]) -> Result<(), String> {
        self.export_keying_material(out, EXPORTER_LABEL, Some(ctx))
            .map(|_| ())
            .map_err(|e| format!("key export: {e}"))
    }
}

fn put_record(out: &mut Vec<u8>, kind: u16, critical: bool, body: &[u8]) {
    let t = if critical { kind | CRITICAL } else { kind };
    out.extend(t.to_be_bytes());
    out.extend(
        u16::try_from(body.len())
            .expect("small record")
            .to_be_bytes(),
    );
    out.extend(body);
}

/// Reads NTS-KE records up to and including End of Message.
fn read_records(r: &mut impl Read) -> io::Result<Vec<(u16, bool, Vec<u8>)>> {
    let mut out = Vec::new();
    for _ in 0..1024 {
        let mut head = [0u8; 4];
        r.read_exact(&mut head)?;
        let t = u16::from_be_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let mut body = vec![0u8; len];
        r.read_exact(&mut body)?;
        let kind = t & !CRITICAL;
        out.push((kind, t & CRITICAL != 0, body));
        if kind == REC_END {
            return Ok(out);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "too many records",
    ))
}

#[derive(Debug, Default)]
struct KeResponse {
    cookies: Vec<Vec<u8>>,
    server: Option<String>,
    port: Option<u16>,
}

fn parse_ke_response(records: &[(u16, bool, Vec<u8>)]) -> Result<KeResponse, String> {
    let mut out = KeResponse::default();
    let (mut protocol, mut aead) = (false, false);
    for (kind, critical, body) in records {
        match *kind {
            REC_END => {}
            REC_NEXT_PROTOCOL => {
                if body.as_slice() != PROTOCOL_NTPV4.to_be_bytes() {
                    return Err("server did not choose NTPv4".into());
                }
                protocol = true;
            }
            REC_ERROR => return Err(format!("server error record {body:02x?}")),
            REC_WARNING => return Err(format!("server warning record {body:02x?}")),
            REC_AEAD => {
                if body.as_slice() != AEAD_AES_SIV_CMAC_256.to_be_bytes() {
                    return Err("server did not choose AEAD_AES_SIV_CMAC_256".into());
                }
                aead = true;
            }
            REC_NEW_COOKIE => {
                if body.is_empty() || body.len() > 1024 {
                    return Err("bad cookie".into());
                }
                if out.cookies.len() < MAX_COOKIES {
                    out.cookies.push(body.clone());
                }
            }
            REC_SERVER => {
                let h = std::str::from_utf8(body).map_err(|_| "bad server record")?;
                if !valid_host(h) {
                    return Err("bad server record".into());
                }
                out.server = Some(h.to_string());
            }
            REC_PORT => {
                let p: [u8; 2] = body.as_slice().try_into().map_err(|_| "bad port record")?;
                out.port = Some(u16::from_be_bytes(p));
            }
            _ if *critical => return Err(format!("unknown critical record {kind}")),
            _ => {}
        }
    }
    if !protocol || !aead {
        return Err("server did not negotiate NTPv4 with AES-SIV".into());
    }
    if out.cookies.is_empty() {
        return Err("no cookies".into());
    }
    Ok(out)
}

fn pad4(n: usize) -> usize {
    n.div_ceil(4) * 4
}

fn put_ef(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    let len = 4 + pad4(body.len());
    out.extend(kind.to_be_bytes());
    out.extend(u16::try_from(len).expect("small field").to_be_bytes());
    out.extend(body);
    out.resize(out.len() + pad4(body.len()) - body.len(), 0);
}

/// An authenticator field over `aad` (the packet so far), with `plaintext`
/// as encrypted extension fields.
fn authenticator(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes128SivAead::new_from_slice(key).map_err(|_| "bad key")?;
    let ct = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "encryption failed")?;
    let mut body = Vec::new();
    body.extend(u16::try_from(NONCE_LEN).expect("16").to_be_bytes());
    body.extend(
        u16::try_from(ct.len())
            .map_err(|_| "too long")?
            .to_be_bytes(),
    );
    body.extend(nonce);
    body.extend(&ct);
    body.resize(4 + pad4(NONCE_LEN) + pad4(ct.len()), 0);
    let mut out = Vec::new();
    put_ef(&mut out, EF_AUTHENTICATOR, &body);
    Ok(out)
}

/// A client request: mode 3, version 4, our random transmit timestamp, and
/// the Unique Identifier, Cookie and Authenticator extension fields.
fn build_request(
    c2s: &[u8; KEY_LEN],
    transmit: &[u8; 8],
    uid: &[u8; 32],
    cookie: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, String> {
    let mut p = vec![0u8; 48];
    p[0] = 0x23; // LI 0, VN 4, mode 3 (client)
    p[40..48].copy_from_slice(transmit);
    put_ef(&mut p, EF_UNIQUE_ID, uid);
    put_ef(&mut p, EF_COOKIE, cookie);
    let auth = authenticator(c2s, nonce, &p, &[])?;
    p.extend(auth);
    Ok(p)
}

/// One NTP extension field: its type, its offset in the packet and its body.
type Field<'a> = (u16, usize, &'a [u8]);

/// The extension fields of an NTP packet after the header: (type, start
/// offset, body).
fn extension_fields(p: &[u8]) -> Result<Vec<Field<'_>>, String> {
    let mut out = Vec::new();
    let mut i = 48;
    while i < p.len() {
        if p.len() - i < 4 {
            return Err("truncated extension field".into());
        }
        let kind = u16::from_be_bytes([p[i], p[i + 1]]);
        let len = usize::from(u16::from_be_bytes([p[i + 2], p[i + 3]]));
        if len < 4 || len % 4 != 0 || i + len > p.len() {
            return Err("bad extension field length".into());
        }
        out.push((kind, i, &p[i + 4..i + len]));
        i += len;
    }
    Ok(out)
}

/// Decrypts and checks an authenticator field body against `aad`.
fn open_authenticator(key: &[u8; KEY_LEN], body: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if body.len() < 4 {
        return Err("short authenticator".into());
    }
    let nlen = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let clen = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if nlen != NONCE_LEN || 4 + pad4(nlen) + pad4(clen) > body.len() {
        return Err("bad authenticator lengths".into());
    }
    let nonce: [u8; NONCE_LEN] = body[4..4 + NONCE_LEN].try_into().expect("16");
    let ct = &body[4 + pad4(nlen)..4 + pad4(nlen) + clen];
    let cipher = Aes128SivAead::new_from_slice(key).map_err(|_| "bad key")?;
    cipher
        .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad })
        .map_err(|_| "authenticator does not verify".to_string())
}

/// What a verified server response says.
#[derive(Debug)]
struct Verified {
    /// Server transmit time, Unix seconds with fraction.
    transmit: f64,
    /// Synchronisation distance, root_delay / 2 + root_dispersion, seconds.
    lambda: f64,
    cookies: Vec<Vec<u8>>,
}

impl Verified {
    fn reading(&self, rtt: Duration) -> Reading {
        let radius = self.lambda + rtt.as_secs_f64() / 2.0 + MARGIN_SECS + 0.5;
        Reading {
            midpoint: self.transmit.round() as u64,
            radius: radius.ceil().min(f64::from(u32::MAX)) as u32,
            version: VERSION_NTS,
        }
    }
}

fn short_format(b: &[u8]) -> f64 {
    f64::from(u32::from_be_bytes(b.try_into().expect("4"))) / 65536.0
}

/// NTP timestamp (32.32, from 1900) to Unix seconds. Era 1 starts in 2036:
/// seconds below 2^31 are taken as era 1.
fn ntp_to_unix(b: &[u8]) -> Option<f64> {
    let v = u64::from_be_bytes(b.try_into().expect("8"));
    let mut secs = v >> 32;
    if secs < (1 << 31) {
        secs += 1 << 32;
    }
    let unix = secs.checked_sub(NTP_UNIX_OFFSET)?;
    Some(unix as f64 + (v & 0xffff_ffff) as f64 / 4_294_967_296.0)
}

/// Checks a server response to our request: an authenticated server reply
/// to our transmit timestamp and Unique Identifier, from a synchronised
/// server.
fn verify_response(
    p: &[u8],
    s2c: &[u8; KEY_LEN],
    transmit: &[u8; 8],
    uid: &[u8; 32],
) -> Result<Verified, String> {
    if p.len() < 48 {
        return Err("short packet".into());
    }
    let (li, vn, mode) = (p[0] >> 6, (p[0] >> 3) & 7, p[0] & 7);
    if mode != 4 || vn != 4 {
        return Err(format!(
            "not an NTPv4 server reply (version {vn}, mode {mode})"
        ));
    }
    let stratum = p[1];
    if stratum == 0 {
        return Err(format!(
            "kiss-o'-death {:?}",
            String::from_utf8_lossy(&p[12..16])
        ));
    }
    if li == 3 || stratum > 15 {
        return Err("server is not synchronised".into());
    }
    if &p[24..32] != transmit {
        return Err("origin timestamp is not our transmit timestamp".into());
    }
    let fields = extension_fields(p)?;
    let (auth_at, auth_body) = fields
        .iter()
        .find(|(k, _, _)| *k == EF_AUTHENTICATOR)
        .map(|(_, at, b)| (*at, *b))
        .ok_or("no authenticator")?;
    if fields.iter().any(|(_, at, _)| *at > auth_at) {
        return Err("fields after the authenticator".into());
    }
    if !fields
        .iter()
        .any(|(k, at, b)| *k == EF_UNIQUE_ID && *at < auth_at && *b == uid.as_slice())
    {
        return Err("unique identifier missing or not ours".into());
    }
    let plaintext = open_authenticator(s2c, auth_body, &p[..auth_at])?;
    let mut inner = vec![0u8; 48];
    inner.extend(&plaintext);
    let cookies = extension_fields(&inner)?
        .into_iter()
        .filter(|(k, _, b)| *k == EF_COOKIE && !b.is_empty())
        .map(|(_, _, b)| b.to_vec())
        .collect();
    let transmit_unix = ntp_to_unix(&p[40..48]).ok_or("timestamp before 1970")?;
    let lambda = short_format(&p[4..8]) / 2.0 + short_format(&p[8..12]);
    Ok(Verified {
        transmit: transmit_unix,
        lambda,
        cookies,
    })
}

/// An in-process NTS server for tests: NTS-KE over TLS with its own
/// certificate, and authenticated NTPv4 over UDP on 127.0.0.1.
#[cfg(test)]
pub mod testing {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};

    use super::*;

    impl ExportKeys for ServerConnection {
        fn export(&self, out: &mut [u8], ctx: &[u8]) -> Result<(), String> {
            self.export_keying_material(out, EXPORTER_LABEL, Some(ctx))
                .map(|_| ())
                .map_err(|e| format!("key export: {e}"))
        }
    }

    /// How the fake answers NTP requests.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Mode {
        Honest,
        /// Silent: no answer.
        Silent,
        /// Flips a bit of the authenticator's ciphertext.
        ForgeAuthenticator,
        /// Echoes a different unique identifier.
        WrongUniqueId,
        /// Sends the previous request's response again.
        Replay,
        /// Leap indicator 3 (unsynchronised).
        Unsynchronised,
    }

    struct State {
        /// Unix seconds the server claims.
        time: f64,
        mode: Mode,
        keys: HashMap<Vec<u8>, ([u8; KEY_LEN], [u8; KEY_LEN])>,
        last: Option<Vec<u8>>,
        cookies_per_ke: usize,
    }

    pub struct FakeServer {
        pub server: Server,
        pub roots: RootCertStore,
        pub key_exchanges: Arc<AtomicUsize>,
        state: Arc<Mutex<State>>,
    }

    impl FakeServer {
        pub fn start(time: f64) -> Self {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let cert = CertificateDer::from(ck.cert.der().to_vec());
            let mut roots = RootCertStore::empty();
            roots.add(cert.clone()).unwrap();
            let key =
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![ALPN.to_vec()];
            let cfg = Arc::new(cfg);

            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let udp_port = udp.local_addr().unwrap().port();
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp_port = tcp.local_addr().unwrap().port();
            let state = Arc::new(Mutex::new(State {
                time,
                mode: Mode::Honest,
                keys: HashMap::new(),
                last: None,
                cookies_per_ke: 2,
            }));
            let key_exchanges = Arc::new(AtomicUsize::new(0));

            let (st, kes) = (state.clone(), key_exchanges.clone());
            std::thread::spawn(move || {
                for conn in tcp.incoming() {
                    let Ok(tcp) = conn else { continue };
                    kes.fetch_add(1, Ordering::SeqCst);
                    let _ = ke_session(&cfg, tcp, &st, udp_port);
                }
            });
            let st = state.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok((n, from)) = udp.recv_from(&mut buf) {
                    if let Some(resp) = answer(&buf[..n], &st) {
                        let _ = udp.send_to(&resp, from);
                    }
                }
            });
            FakeServer {
                server: Server {
                    host: "localhost".into(),
                    port: tcp_port,
                },
                roots,
                key_exchanges,
                state,
            }
        }

        pub fn set_time(&self, t: f64) {
            self.state.lock().unwrap().time = t;
        }

        pub fn set_mode(&self, m: Mode) {
            self.state.lock().unwrap().mode = m;
        }

        pub fn set_cookies_per_ke(&self, n: usize) {
            self.state.lock().unwrap().cookies_per_ke = n;
        }
    }

    fn ke_session(
        cfg: &Arc<ServerConfig>,
        tcp: TcpStream,
        st: &Mutex<State>,
        udp_port: u16,
    ) -> Result<(), String> {
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        let conn = ServerConnection::new(cfg.clone()).map_err(|e| e.to_string())?;
        let mut tls = StreamOwned::new(conn, tcp);
        let req = read_records(&mut tls).map_err(|e| e.to_string())?;
        let ok = req.iter().any(|(k, _, b)| {
            *k == REC_NEXT_PROTOCOL && b.as_slice() == PROTOCOL_NTPV4.to_be_bytes()
        }) && req.iter().any(|(k, _, b)| {
            *k == REC_AEAD
                && b.windows(2)
                    .any(|w| w == AEAD_AES_SIV_CMAC_256.to_be_bytes())
        });
        let mut c2s = [0u8; KEY_LEN];
        let mut s2c = [0u8; KEY_LEN];
        export(&tls.conn, &mut c2s, 0)?;
        export(&tls.conn, &mut s2c, 1)?;
        let mut out = Vec::new();
        if ok {
            put_record(
                &mut out,
                REC_NEXT_PROTOCOL,
                true,
                &PROTOCOL_NTPV4.to_be_bytes(),
            );
            put_record(
                &mut out,
                REC_AEAD,
                false,
                &AEAD_AES_SIV_CMAC_256.to_be_bytes(),
            );
            let mut s = st.lock().unwrap();
            for _ in 0..s.cookies_per_ke {
                let mut cookie = vec![0u8; 24];
                SystemRandom::new().fill(&mut cookie).unwrap();
                s.keys.insert(cookie.clone(), (c2s, s2c));
                put_record(&mut out, REC_NEW_COOKIE, false, &cookie);
            }
            put_record(&mut out, REC_SERVER, false, b"127.0.0.1");
            put_record(&mut out, REC_PORT, false, &udp_port.to_be_bytes());
        } else {
            put_record(&mut out, REC_ERROR, true, &1u16.to_be_bytes());
        }
        put_record(&mut out, REC_END, true, &[]);
        tls.write_all(&out).map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        tls.conn.send_close_notify();
        let _ = tls.flush();
        Ok(())
    }

    fn unix_to_ntp(t: f64) -> [u8; 8] {
        let secs = (t.floor() as u64 + NTP_UNIX_OFFSET) & 0xffff_ffff;
        let frac = ((t - t.floor()) * 4_294_967_296.0) as u64;
        ((secs << 32) | frac).to_be_bytes()
    }

    fn answer(req: &[u8], st: &Mutex<State>) -> Option<Vec<u8>> {
        let mut s = st.lock().unwrap();
        if s.mode == Mode::Silent || req.len() < 48 || req[0] & 7 != 3 {
            return None;
        }
        if s.mode == Mode::Replay
            && let Some(last) = s.last.clone()
        {
            return Some(last);
        }
        let fields = extension_fields(req).ok()?;
        let uid = fields
            .iter()
            .find(|(k, _, _)| *k == EF_UNIQUE_ID)?
            .2
            .to_vec();
        let cookie = fields.iter().find(|(k, _, _)| *k == EF_COOKIE)?.2.to_vec();
        let (auth_at, auth) = fields
            .iter()
            .find(|(k, _, _)| *k == EF_AUTHENTICATOR)
            .map(|(_, at, b)| (*at, *b))?;
        let (c2s, s2c) = s.keys.remove(&cookie)?;
        open_authenticator(&c2s, auth, &req[..auth_at]).ok()?;

        let mut p = vec![0u8; 48];
        let li = if s.mode == Mode::Unsynchronised { 3 } else { 0 };
        p[0] = (li << 6) | (4 << 3) | 4;
        p[1] = 2;
        p[4..8].copy_from_slice(&(65536u32 / 100).to_be_bytes()); // root delay 10 ms
        p[8..12].copy_from_slice(&(65536u32 / 100).to_be_bytes()); // root dispersion 10 ms
        p[24..32].copy_from_slice(&req[40..48]);
        let now = unix_to_ntp(s.time);
        p[32..40].copy_from_slice(&now);
        p[40..48].copy_from_slice(&now);
        let mut echo = uid;
        if s.mode == Mode::WrongUniqueId {
            echo[0] ^= 1;
        }
        put_ef(&mut p, EF_UNIQUE_ID, &echo);
        // One fresh cookie for the one used.
        let mut fresh = vec![0u8; 24];
        SystemRandom::new().fill(&mut fresh).unwrap();
        s.keys.insert(fresh.clone(), (c2s, s2c));
        let mut plain = Vec::new();
        put_ef(&mut plain, EF_COOKIE, &fresh);
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).unwrap();
        let mut a = authenticator(&s2c, &nonce, &p, &plain).ok()?;
        if s.mode == Mode::ForgeAuthenticator {
            let n = a.len();
            a[n - 1] ^= 1;
            a[4 + 4 + NONCE_LEN] ^= 1;
        }
        p.extend(a);
        s.last = Some(p.clone());
        Some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{FakeServer, Mode};
    use super::*;

    const T: f64 = 1_800_000_000.25;

    fn client(f: &FakeServer) -> Client {
        Client::with_roots(f.roots.clone())
    }

    #[test]
    fn server_parsing() {
        let s: Server = "Time.Cloudflare.com".parse().unwrap();
        assert_eq!((s.host.as_str(), s.port), ("time.cloudflare.com", KE_PORT));
        let s: Server = "nts.example:4461".parse().unwrap();
        assert_eq!(s.port, 4461);
        for bad in [
            "",
            "host:0",
            "host:x",
            "-host",
            "ho st",
            "a@b",
            "host:99999",
            "[::1]:4460",
        ] {
            assert!(bad.parse::<Server>().is_err(), "{bad}");
        }
        assert_eq!(default_servers().len(), 5);
        check_distinct(&default_servers()).unwrap();
        let mut twice = default_servers();
        twice.push("time.cloudflare.com:4461".parse().unwrap());
        assert!(check_distinct(&twice).is_err());
    }

    #[test]
    fn good_reading() {
        let f = FakeServer::start(T);
        let (r, rtt) = client(&f).query(&f.server, Duration::from_secs(2)).unwrap();
        assert_eq!(r.version, VERSION_NTS);
        assert_eq!(r.midpoint, T.round() as u64);
        // λ = 5 ms + 10 ms, plus half a local round trip, the margin and
        // rounding: two seconds.
        assert!(rtt < Duration::from_secs(1));
        assert_eq!(r.radius, 2);
        assert!(r.midpoint - u64::from(r.radius) <= T as u64);
        assert!(r.midpoint + u64::from(r.radius) >= T as u64);
    }

    #[test]
    fn cookies_are_reused_and_replenished() {
        let f = FakeServer::start(T);
        f.set_cookies_per_ke(1);
        let c = client(&f);
        for _ in 0..5 {
            c.query(&f.server, Duration::from_secs(2)).unwrap();
        }
        // One handshake: every response brought a fresh cookie.
        assert_eq!(f.key_exchanges.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A failed exchange drops the session; the next query handshakes again.
        f.set_mode(Mode::Silent);
        assert!(c.query(&f.server, Duration::from_millis(200)).is_err());
        f.set_mode(Mode::Honest);
        c.query(&f.server, Duration::from_secs(2)).unwrap();
        assert_eq!(f.key_exchanges.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn forged_or_mismatched_responses_are_refused() {
        let f = FakeServer::start(T);
        let c = client(&f);
        for (mode, want) in [
            (Mode::ForgeAuthenticator, "authenticator does not verify"),
            (Mode::WrongUniqueId, "unique identifier"),
            (Mode::Unsynchronised, "not synchronised"),
        ] {
            f.set_mode(mode);
            let e = c.query(&f.server, Duration::from_secs(2)).unwrap_err();
            assert!(e.contains(want), "{mode:?}: {e}");
        }
    }

    #[test]
    fn replayed_response_is_refused() {
        let f = FakeServer::start(T);
        let c = client(&f);
        c.query(&f.server, Duration::from_secs(2)).unwrap();
        f.set_mode(Mode::Replay);
        let e = c.query(&f.server, Duration::from_secs(2)).unwrap_err();
        assert!(e.contains("origin timestamp"), "{e}");
    }

    #[test]
    fn untrusted_certificate_is_refused() {
        let f = FakeServer::start(T);
        // The default client trusts only the WebPKI roots, not the fake's.
        let e = Client::default()
            .query(&f.server, Duration::from_secs(2))
            .unwrap_err();
        assert!(e.contains("NTS-KE"), "{e}");
    }

    #[test]
    fn ntp_timestamps() {
        let ts =
            (((1_800_000_000u64 + NTP_UNIX_OFFSET) & 0xffff_ffff) << 32 | (1 << 31)).to_be_bytes();
        assert_eq!(ntp_to_unix(&ts), Some(1_800_000_000.5));
        // Era 1: after February 2036 the seconds field wraps.
        let t2037 = 2_115_000_000u64;
        let ts = (((t2037 + NTP_UNIX_OFFSET) & 0xffff_ffff) << 32).to_be_bytes();
        assert_eq!(ntp_to_unix(&ts), Some(t2037 as f64));
    }

    /// Queries the default servers over the internet and verifies each
    /// answer: `cargo test --lib live_nts -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs outbound TCP 4460 and UDP 123"]
    fn live_nts() {
        let c = Client::default();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut ok = 0;
        for s in default_servers() {
            match c.query(&s, Duration::from_secs(5)) {
                Ok((r, rtt)) => {
                    println!(
                        "{}: midpoint {} radius {} (local clock {now}) rtt {rtt:?}",
                        s.host, r.midpoint, r.radius
                    );
                    assert!(r.midpoint.abs_diff(now) < 60, "{} far off", s.host);
                    // Again on the same session: a cookie from the reply.
                    c.query(&s, Duration::from_secs(5)).unwrap();
                    ok += 1;
                }
                Err(e) => println!("{}: {e}", s.host),
            }
        }
        assert!(ok >= 3, "only {ok} servers answered");
    }
}
