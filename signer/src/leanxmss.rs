//! Threshold leanXMSS shares (`leanxmss-threshold-prawns-v0`), attestations
//! only: the optional threshold extension of the remote signing API.
//!
//! A share signs in two phases. `PQ_THRESHOLD_RESERVE` binds the epoch's
//! attestation leaf to one instance (`ATTESTATION`, slot) durably, then
//! returns the round-1 shares of every quorum holding this share, one string
//! per attempt. `PQ_THRESHOLD_SIGN` takes the typed attestation, the combined
//! ρ, the leaf's commitment proof and the quorums. It checks, before it
//! writes anything, the instance against the reservation, the quorums, the
//! commitment proof against the cache root pinned from the keystore, and ρ
//! against the commitment. Then trusted time, then slashing protection
//! (recorded), then the leaf record (written by tlxmss before it computes),
//! and only then returns one round-2 block per quorum.
//!
//! Every start recovers: the leaf records open in [`Mode::Recover`], so the
//! attestation range stays closed until the first trusted-time reading, and
//! then opens from the first epoch the clock allows (`C + k + 2`, so `C + 3`
//! at the default `k = 1`). The clock's own check refuses targets at or below
//! its floor, sources below `C + k` (waived for a run that starts by epoch
//! 1, the clock's genesis exception), and targets past its horizon, on every
//! request. A rolled-back or wiped record therefore can't reopen a leaf a
//! previous run released: that run released nothing past its own horizon.
//!
//! The VC (or charon) never sends a key, a context or a leaf: the signer
//! derives the leaf from its keystore's orbit-v0 layout anchored at the Izar
//! fork epoch, and each round-1 context from the group key, the slot and the
//! attempt.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tlxmss::guard::Mode;
use tlxmss::keystore::{Keystore, ROLE_VALIDATOR};
use tlxmss::layout::{ATTESTATION_BASE, Layout, ORBIT_V0, RARE_BASE, Role as LayoutRole};
use tlxmss::steps::{Pin, ROUND1_CONTEXT_LEN, Signer, StepError};
use tlxmss::wots::{Digest, MESSAGE_LEN, Message, N};

use crate::anti_rollback::{Refusal, TrustedClock};
use crate::network::{Izar, Network, SLOTS_PER_EPOCH};
use crate::signing::{self, Policy, PrepareError, SignBody, SignRequest, SlashingCheck};
use crate::slashing::{SlashingDb, SlashingError};

/// The keystore scheme of a threshold leanXMSS share.
pub const SCHEME: &str = tlxmss::keystore::SCHEME;
/// A leanXMSS group public key, `P || root`.
pub type GroupKey = [u8; 40];
/// The code of `ATTESTATION` in a round-1 context.
pub const DUTY_ATTESTATION: u8 = 1;
const ROUND1_DOMAIN: &[u8] = b"threshold-leanxmss/v1";
/// Attempts per reserve request, as the API caps them.
pub const MAX_ATTEMPTS: usize = 16;
/// Reservations kept per key; older epochs are closed to new reservations.
const RESERVATIONS_KEPT: usize = 64;
/// At most 16 shares: quorums are 16-bit masks.
const MAX_OPERATORS: usize = 16;

// A leanXMSS message is the 32-byte signing root and 8 zero bytes.
const _: () = assert!(MESSAGE_LEN == 40 && ROUND1_CONTEXT_LEN == 32);

/// Whether `json` is a threshold leanXMSS keystore, by its `scheme`.
pub fn is_threshold_keystore(json: &str) -> bool {
    #[derive(Deserialize)]
    struct Probe {
        scheme: Option<String>,
    }
    serde_json::from_str::<Probe>(json)
        .ok()
        .and_then(|p| p.scheme)
        .is_some_and(|s| s == SCHEME)
}

/// `SHA-256("threshold-leanxmss/v1" || pubkey || u8(1) || u64le(slot) ||
/// u32le(attempt))`, the mask context of an attestation's round-1 shares.
pub fn round1_context(pubkey: &GroupKey, slot: u64, attempt: u32) -> [u8; ROUND1_CONTEXT_LEN] {
    Sha256::new()
        .chain_update(ROUND1_DOMAIN)
        .chain_update(pubkey)
        .chain_update([DUTY_ATTESTATION])
        .chain_update(slot.to_le_bytes())
        .chain_update(attempt.to_le_bytes())
        .finalize()
        .into()
}

/// The `t`-of-`n` quorums holding share `index`, as bitmasks, ascending.
pub fn quorums(n: usize, t: usize, index: usize) -> Vec<u16> {
    (0..1u32 << n)
        .filter(|m| m.count_ones() as usize == t && m & (1 << index) != 0)
        .map(|m| m as u16)
        .collect()
}

/// The 0-based share indices of a quorum, ascending.
pub fn members(quorum: u16) -> Vec<usize> {
    (0..16).filter(|i| quorum & (1 << i) != 0).collect()
}

/// The 40-byte leanXMSS message of a signing root.
pub fn message(signing_root: &[u8; 32]) -> Message {
    let mut m = [0; MESSAGE_LEN];
    m[..32].copy_from_slice(signing_root);
    m
}

/// How a refusal maps to HTTP, as the API's status split has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// 400: malformed, or a request no retry can make valid.
    BadRequest,
    /// 403: policy refuses it.
    Forbidden,
    /// 412: slashing protection, the leaf record, the reservation or the
    /// trusted-time fence refuses it.
    Precondition,
    /// 503: not yet: waiting for trusted time, or past its horizon.
    Unavailable,
    /// 500: the signer failed.
    Internal,
}

#[derive(Debug)]
pub struct Error {
    pub status: Status,
    /// A short machine-readable reason, when one helps the caller.
    pub code: Option<&'static str>,
    pub message: String,
}

impl Error {
    fn new(status: Status, code: Option<&'static str>, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    fn bad(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Status::BadRequest, Some(code), message)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// A tlxmss refusal or failure outside the checks this module makes first.
fn step_error(e: StepError) -> Error {
    match e {
        StepError::Invalid(m) => Error::bad("invalid", m),
        StepError::Refused(m) => Error::new(Status::Precondition, Some("leaf"), m),
        StepError::Failed(m) => Error::bad("failed", m),
        StepError::NoCommitment(m) => Error::bad("commitment_proof_required", m),
    }
}

/// `PQ_THRESHOLD_RESERVE`'s `reserve`.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Reserve {
    pub instance_type: String,
    pub slot: signing::U64,
    pub attempts: Vec<u32>,
}

/// `PQ_THRESHOLD_SIGN`'s `threshold_sign`.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct ThresholdSign {
    pub request: SignRequest,
    pub rho: String,
    #[serde(default)]
    pub commitment_proof: Option<String>,
    pub quorums: Vec<String>,
}

/// The two request types a share signs.
#[derive(Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Request {
    #[serde(rename = "PQ_THRESHOLD_RESERVE")]
    Reserve { reserve: Reserve },
    #[serde(rename = "PQ_THRESHOLD_SIGN")]
    Sign { threshold_sign: Box<ThresholdSign> },
}

impl Request {
    pub fn kind(&self) -> &'static str {
        match self {
            Request::Reserve { .. } => "pq_threshold_reserve",
            Request::Sign { .. } => "pq_threshold_sign",
        }
    }
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct ReserveResponse {
    pub leaf: String,
    pub shares: Vec<String>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Block {
    pub quorum: String,
    pub round2: String,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct SignResponse {
    pub leaf: String,
    pub blocks: Vec<Block>,
}

/// The durable leaf-to-instance bindings of a key: the slot reserved at each
/// epoch's attestation leaf, and the epoch below which nothing is reserved
/// any more.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
struct Reservations {
    floor_epoch: u64,
    slots: BTreeMap<u64, u64>,
}

struct Share {
    pubkey: GroupKey,
    index: usize,
    threshold: usize,
    operators: usize,
    signer: Signer,
    layout: Layout,
    /// The key's attestation range, the guard partition the fence raises.
    attestation: (u32, u32),
    quorums: Vec<u16>,
    fenced: Mutex<bool>,
    reservations: Mutex<Reservations>,
    reservations_path: PathBuf,
}

/// The threshold shares this signer holds, by group key.
pub struct ThresholdKeys {
    shares: BTreeMap<GroupKey, Share>,
    izar: Izar,
    gvr: [u8; 32],
    db: SlashingDb,
}

fn write_durable(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn parse_hex<const L: usize>(s: &str, what: &'static str) -> Result<[u8; L], Error> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::bad(what, format!("{what} must be {L} hex bytes")))
}

/// The paths of the threshold keystores in `dir`, sorted.
fn threshold_keystores(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "json")
            && is_threshold_keystore(&fs::read_to_string(&path)?)
        {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

impl ThresholdKeys {
    /// Loads every threshold keystore in `keystores_dir` (password in the
    /// sibling `*.txt`), with its leaf records and reservations under
    /// `data_dir/leanxmss/`. `None` when there are none. Each keystore must
    /// be for this chain (`chain_id`), the validator role and the orbit-v0
    /// layout, with `cache.hash_tree_root`; at most one share per group key.
    pub fn load(
        keystores_dir: &Path,
        data_dir: &Path,
        network: &Network,
    ) -> anyhow::Result<Option<Self>> {
        let paths = threshold_keystores(keystores_dir)?;
        if paths.is_empty() {
            return Ok(None);
        }
        let Some(izar) = network.izar else {
            bail!(
                "{} holds threshold leanXMSS keystores, but network {} schedules no Izar: pass a config.yaml with IZAR_FORK_EPOCH",
                keystores_dir.display(),
                network.name
            );
        };
        let root = data_dir.join("leanxmss");
        let layout = Layout::orbit_v0(izar.epoch, LayoutRole::Core, 0);
        // One share per group key, checked before any record opens.
        let mut seen = std::collections::BTreeSet::new();
        for path in &paths {
            let keystore = Keystore::read(path).map_err(anyhow::Error::msg)?;
            if !seen.insert(keystore.pubkey.to_lowercase()) {
                bail!(
                    "{}: a second share of a group key this signer already holds",
                    path.display()
                );
            }
        }
        let mut shares = BTreeMap::new();
        for path in paths {
            let share = Self::load_share(&path, &root, &izar, &layout)
                .with_context(|| format!("threshold keystore {}", path.display()))?;
            tracing::info!(
                pubkey = %hex0x(&share.pubkey),
                index = share.index,
                threshold = share.threshold,
                operators = share.operators,
                path = %path.display(),
                "loaded threshold leanXMSS share"
            );
            shares.insert(share.pubkey, share);
        }
        let db =
            SlashingDb::open_leanxmss(&root.join("slashing"), network.genesis_validators_root)?;
        Ok(Some(Self {
            shares,
            izar,
            gvr: network.genesis_validators_root,
            db,
        }))
    }

    fn load_share(path: &Path, root: &Path, izar: &Izar, layout: &Layout) -> anyhow::Result<Share> {
        let keystore = Keystore::read(path).map_err(anyhow::Error::msg)?;
        if keystore.chain_id != izar.chain_id {
            bail!(
                "the keystore is for chain {}, the network is chain {}",
                keystore.chain_id,
                izar.chain_id
            );
        }
        if keystore.role != ROLE_VALIDATOR {
            bail!(
                "the keystore's role is {}, not a validator's",
                keystore.role
            );
        }
        if keystore.layout.as_deref() != Some(ORBIT_V0) {
            bail!(
                "the keystore's layout is {:?}, not {ORBIT_V0}",
                keystore.layout
            );
        }
        if keystore.origin.is_some() {
            tracing::warn!(
                path = %path.display(),
                origin = ?keystore.origin,
                "a trusted dealer made this key: it saw every share, so use it for disposable keys only"
            );
        }
        let pin = Pin::from_keystore(&keystore).map_err(anyhow::Error::msg)?;
        let pubkey: GroupKey =
            parse_hex(&keystore.pubkey, "pubkey").map_err(|e| anyhow::anyhow!("{e}"))?;
        let (threshold, operators, index) = (
            keystore.threshold as usize,
            keystore.operators as usize,
            keystore.index as usize,
        );
        if operators > MAX_OPERATORS || index >= operators {
            bail!("share {index} of {operators}: at most {MAX_OPERATORS} shares");
        }
        let attestation: Vec<(u32, u32)> = pin
            .ranges
            .as_slice()
            .iter()
            .copied()
            .filter(|&(first, last)| first >= ATTESTATION_BASE && last < RARE_BASE)
            .collect();
        let [attestation] = attestation[..] else {
            bail!("the key needs exactly one attestation range, it has {attestation:?}");
        };

        let dir = root.join(hex::encode(pubkey));
        let records = dir.join("records");
        fs::create_dir_all(&records)?;
        let password = zeroize::Zeroizing::new(
            fs::read_to_string(path.with_extension("txt")).context("reading the password")?,
        );
        // Recover on every start, the first included: a wiped or rolled-back
        // record looks like a first start, so nothing opens before the fence.
        let signer = Signer::open_proved(
            path,
            password.trim_end_matches(['\n', '\r']),
            &records,
            &pin,
            Mode::Recover,
        )
        .map_err(anyhow::Error::msg)?;
        let reservations_path = dir.join("reservations.json");
        let reservations = match fs::read(&reservations_path) {
            Ok(b) => serde_json::from_slice(&b).context("reservations")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Reservations::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Share {
            pubkey,
            index,
            threshold,
            operators,
            signer,
            layout: *layout,
            attestation,
            quorums: quorums(operators, threshold, index),
            fenced: Mutex::new(false),
            reservations: Mutex::new(reservations),
            reservations_path,
        })
    }

    /// The group keys, `0x`-prefixed.
    pub fn public_keys(&self) -> Vec<String> {
        self.shares.keys().map(|k| hex0x(k)).collect()
    }

    pub fn contains(&self, pubkey: &GroupKey) -> bool {
        self.shares.contains_key(pubkey)
    }

    pub fn len(&self) -> usize {
        self.shares.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }

    /// Imports an EIP-8559 file: the used leaves of each key it names into
    /// its records (a union: nothing reopens) and its attestation watermarks
    /// into slashing protection. Run it before serving.
    pub fn import_interchange(&self, json: &str) -> anyhow::Result<usize> {
        let mut file: serde_json::Value = serde_json::from_str(json).context("EIP-8559 file")?;
        let data = file["data"].as_array().cloned().unwrap_or_default();
        let ours: Vec<serde_json::Value> = data
            .into_iter()
            .filter(|e| {
                e["pubkey"]
                    .as_str()
                    .and_then(|p| parse_hex::<40>(p, "pubkey").ok())
                    .is_some_and(|k| self.shares.contains_key(&k))
            })
            .collect();
        let mut imported = 0;
        for (pubkey, share) in &self.shares {
            let listed = ours.iter().any(|e| {
                e["pubkey"]
                    .as_str()
                    .is_some_and(|p| p.eq_ignore_ascii_case(&hex0x(pubkey)))
            });
            if !listed {
                continue;
            }
            let leaves = share
                .signer
                .import_8559(&self.gvr, json)
                .map_err(|e| anyhow::anyhow!("{}: {e}", hex0x(pubkey)))?;
            tracing::info!(pubkey = %hex0x(pubkey), ranges = ?leaves.ranges, "imported used leaves");
            imported += 1;
        }
        file["data"] = serde_json::Value::Array(ours);
        self.db.import(file.to_string().as_bytes())?;
        Ok(imported)
    }

    fn share(&self, pubkey: &GroupKey) -> Result<&Share, Error> {
        self.shares
            .get(pubkey)
            .ok_or_else(|| Error::new(Status::BadRequest, None, "public key not found"))
    }

    /// Opens the attestation range once trusted time has its first reading:
    /// raises its floor to the leaf of the first epoch the clock allows.
    fn fence(&self, share: &Share, clock: &TrustedClock) -> Result<(), Error> {
        let mut fenced = share.fenced.lock().expect("lock poisoned");
        if *fenced {
            return Ok(());
        }
        let floor = clock.floor_epoch().ok_or_else(|| {
            Error::new(
                Status::Unavailable,
                Some("not_ready"),
                "waiting for trusted time before the leaf records open",
            )
        })?;
        let first_epoch = floor.saturating_add(1);
        let (first, last) = share.attestation;
        let end = u64::from(last) + 1;
        let cursor = match share.layout.attestation_leaf(first_epoch) {
            Ok(leaf) => u64::from(leaf).clamp(u64::from(first), end),
            Err(_) if first_epoch < share.layout.anchor_epoch => u64::from(first),
            Err(_) => end,
        };
        share
            .signer
            .guard()
            .raise_floor(first, cursor)
            .map_err(|e| Error::new(Status::Internal, None, e))?;
        tracing::info!(
            pubkey = %hex0x(&share.pubkey),
            first_epoch,
            leaf = cursor,
            "leaf records recovered: attestations open from the trusted-time fence"
        );
        *fenced = true;
        Ok(())
    }

    /// The attestation leaf of `epoch`, which the key must cover.
    fn leaf(&self, share: &Share, epoch: u64) -> Result<u32, Error> {
        if epoch < self.izar.epoch {
            return Err(Error::bad(
                "before_izar",
                format!("epoch {epoch} is before Izar"),
            ));
        }
        let leaf = share
            .layout
            .attestation_leaf(epoch)
            .map_err(|e| Error::bad("not_covered", e))?;
        let (first, last) = share.attestation;
        if !(first..=last).contains(&leaf) {
            return Err(Error::new(
                Status::BadRequest,
                Some("not_covered"),
                format!("the key has no leaf for epoch {epoch}"),
            ));
        }
        Ok(leaf)
    }

    /// Phase 1. Blocking: it writes the reservation.
    pub fn reserve(
        &self,
        pubkey: &GroupKey,
        req: &Reserve,
        clock: &TrustedClock,
    ) -> Result<ReserveResponse, Error> {
        let share = self.share(pubkey)?;
        if req.instance_type != "ATTESTATION" {
            return Err(Error::bad("instance_type", "only ATTESTATION is defined"));
        }
        if req.attempts.is_empty()
            || req.attempts.len() > MAX_ATTEMPTS
            || req.attempts[0] == 0
            || req.attempts.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(Error::bad(
                "attempts",
                format!(
                    "attempts must be 1 to {MAX_ATTEMPTS} strictly ascending positive integers"
                ),
            ));
        }
        let slot = req.slot.0;
        let epoch = slot / SLOTS_PER_EPOCH;
        let leaf = self.leaf(share, epoch)?;
        self.fence(share, clock)?;
        // The clock's window for a target of this epoch; the source is not
        // known yet, so it is checked in phase 2.
        clock_check(
            clock,
            &SlashingCheck::Attestation {
                source: epoch,
                target: epoch,
            },
        )?;

        // Under the reservation lock: refuse a conflicting binding, compute
        // the shares (which writes nothing), then persist a new binding, all
        // before anything is returned.
        let mut res = share.reservations.lock().expect("lock poisoned");
        let new = match res.slots.get(&epoch) {
            Some(&s) if s == slot => false,
            Some(&s) => {
                return Err(Error::new(
                    Status::Precondition,
                    Some("reserved"),
                    format!("leaf {leaf} is reserved for slot {s}"),
                ));
            }
            None if epoch < res.floor_epoch => {
                return Err(Error::new(
                    Status::Precondition,
                    Some("reserved"),
                    format!(
                        "epoch {epoch} is below the reservation floor {}",
                        res.floor_epoch
                    ),
                ));
            }
            None => true,
        };

        let mut shares = Vec::with_capacity(req.attempts.len());
        for &attempt in &req.attempts {
            let context = round1_context(pubkey, slot, attempt);
            let mut bytes = Vec::with_capacity(share.quorums.len() * N);
            for &q in &share.quorums {
                let part = share
                    .signer
                    .round1_share(leaf, &members(q), &context)
                    .map_err(step_error)?;
                bytes.extend_from_slice(&part);
            }
            shares.push(hex0x(&bytes));
        }

        if new {
            let mut next = res.clone();
            next.slots.insert(epoch, slot);
            while next.slots.len() > RESERVATIONS_KEPT {
                let (oldest, _) = next.slots.pop_first().expect("not empty");
                next.floor_epoch = next.floor_epoch.max(oldest + 1);
            }
            write_durable(
                &share.reservations_path,
                &serde_json::to_vec(&next).expect("serialize"),
            )
            .map_err(|e| Error::new(Status::Internal, None, format!("reservation: {e}")))?;
            *res = next;
        }
        Ok(ReserveResponse {
            leaf: leaf.to_string(),
            shares,
        })
    }

    /// Phase 2. Blocking: it writes slashing protection and the leaf record.
    pub fn sign(
        &self,
        pubkey: &GroupKey,
        req: &ThresholdSign,
        network: &Network,
        policy: &Policy,
        clock: &TrustedClock,
    ) -> Result<SignResponse, Error> {
        let share = self.share(pubkey)?;
        let SignBody::Attestation {
            fork_info,
            attestation,
        } = &req.request.body
        else {
            return Err(Error::bad("request", "the request must be an ATTESTATION"));
        };
        if fork_info.fork.current_version.0 != self.izar.version
            || fork_info.fork.epoch.0 != self.izar.epoch
        {
            return Err(Error::bad("fork_info", "fork_info must name the Izar fork"));
        }
        let (slot, target) = (attestation.slot.0, attestation.target.epoch.0);
        let epoch = slot / SLOTS_PER_EPOCH;
        if target != epoch {
            return Err(Error::bad(
                "target",
                format!("target epoch {target} is not the epoch of slot {slot}"),
            ));
        }
        let leaf = self.leaf(share, epoch)?;
        let prepared = signing::prepare(&req.request, network, policy).map_err(|e| match e {
            PrepareError::Forbidden(_) | PrepareError::Refused(_) => {
                Error::new(Status::Forbidden, None, e.to_string())
            }
            _ => Error::new(Status::BadRequest, None, e.to_string()),
        })?;
        let check = prepared
            .slashing
            .expect("an attestation has a slashing check");

        // The instance bound in phase 1.
        match share
            .reservations
            .lock()
            .expect("lock poisoned")
            .slots
            .get(&epoch)
        {
            Some(&s) if s == slot => {}
            Some(&s) => {
                return Err(Error::new(
                    Status::Precondition,
                    Some("reserved"),
                    format!("leaf {leaf} is reserved for slot {s}, not {slot}"),
                ));
            }
            None => {
                return Err(Error::new(
                    Status::Precondition,
                    Some("not_reserved"),
                    format!("leaf {leaf} has no reservation: send PQ_THRESHOLD_RESERVE first"),
                ));
            }
        }

        let mut quorums = Vec::with_capacity(req.quorums.len());
        for q in &req.quorums {
            let mask: u16 = q
                .parse()
                .map_err(|_| Error::bad("quorums", format!("quorum {q:?} is not a bitmask")))?;
            if mask.count_ones() as usize != share.threshold
                || u32::from(mask) >> share.operators != 0
                || mask & (1 << share.index) == 0
            {
                return Err(Error::bad(
                    "quorums",
                    format!(
                        "quorum {mask} must be {} of {} shares, share {} among them",
                        share.threshold, share.operators, share.index
                    ),
                ));
            }
            if quorums.contains(&mask) {
                return Err(Error::bad("quorums", format!("quorum {mask} repeats")));
            }
            quorums.push(mask);
        }
        if quorums.is_empty() {
            return Err(Error::bad("quorums", "at least one quorum"));
        }
        let rho: Digest = parse_hex::<N>(&req.rho, "rho")?;
        let proof = req
            .commitment_proof
            .as_deref()
            .map(|p| {
                hex::decode(p.strip_prefix("0x").unwrap_or(p))
                    .map_err(|_| Error::bad("commitment_proof", "commitment_proof must be hex"))
            })
            .transpose()?;

        self.fence(share, clock)?;
        clock_check(clock, &check)?;

        // The commitment, by proof against the pinned cache root, then ρ.
        // Neither writes anything. check_rho also asks for the proof when
        // the signer holds no commitment, as after a restart.
        if let Some(proof) = &proof
            && let Err(StepError::NoCommitment(_)) = share.signer.check_rho(leaf, &rho)
        {
            share.signer.add_proof(leaf, proof).map_err(|e| match e {
                StepError::Failed(m) => Error::bad("commitment_proof", m),
                e => step_error(e),
            })?;
        }
        share.signer.check_rho(leaf, &rho).map_err(|e| match e {
            StepError::Failed(m) => Error::bad("rho", m),
            e => step_error(e),
        })?;

        self.db
            .check_and_record(pubkey, check, &prepared.signing_root)
            .map_err(|e| match e {
                SlashingError::Violation(m) => {
                    Error::new(Status::Precondition, Some("slashing"), m)
                }
                e => Error::new(Status::Internal, None, e.to_string()),
            })?;

        let message = message(&prepared.signing_root);
        let mut blocks = Vec::with_capacity(quorums.len());
        for q in quorums {
            let part = share
                .signer
                .round2_shares(leaf, &message, &members(q), &rho)
                .map_err(step_error)?;
            blocks.push(Block {
                quorum: q.to_string(),
                round2: hex0x(&part),
            });
        }
        Ok(SignResponse {
            leaf: leaf.to_string(),
            blocks,
        })
    }
}

fn clock_check(clock: &TrustedClock, check: &SlashingCheck) -> Result<(), Error> {
    clock.check(check).map_err(|e| {
        // A target past the horizon becomes signable as time moves on: it is
        // temporary here, unlike the floor and the source fence.
        let status = match e {
            Refusal::NotReady | Refusal::Stale | Refusal::Horizon { .. } => Status::Unavailable,
            Refusal::Floor { .. } | Refusal::Source { .. } => Status::Precondition,
        };
        Error::new(status, Some(e.reason()), e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quorums_follow_charon() {
        // The same vectors as charon and pq-silver's wire tests.
        assert_eq!(quorums(4, 3, 0), [7, 11, 13]);
        assert_eq!(quorums(4, 3, 1), [7, 11, 14]);
        assert_eq!(quorums(4, 3, 3), [11, 13, 14]);
        assert_eq!(quorums(10, 5, 0).len(), 126);
        assert_eq!(members(13), [0, 2, 3]);
    }

    #[test]
    fn round1_context_vector() {
        // Computed independently: python3 -c "import hashlib,struct;
        // print(hashlib.sha256(b'threshold-leanxmss/v1'+bytes(range(40))+b'\x01'
        // +struct.pack('<Q',36)+struct.pack('<I',2)).hexdigest())"
        let pubkey: GroupKey = std::array::from_fn(|i| i as u8);
        assert_eq!(
            hex::encode(round1_context(&pubkey, 36, 2)),
            "eb614c22557dce2d1e215bbb81df1312a6a6b8d96fa38d92ef6d5d0006308d06"
        );
    }

    #[test]
    fn scheme_probe() {
        assert!(is_threshold_keystore(&format!(
            r#"{{"scheme":"{SCHEME}"}}"#
        )));
        assert!(!is_threshold_keystore(r#"{"crypto":{},"pubkey":"aa"}"#));
        assert!(!is_threshold_keystore(r#"{"scheme":"leanxmss"}"#));
        assert!(!is_threshold_keystore("not json"));
    }
}
