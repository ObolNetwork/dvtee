//! Settings pinned from the cluster lock.
//!
//! On first start with `--cluster-lock`, the signer checks the lock, checks
//! that every loaded key is one of its public shares at a single operator
//! index, and stores the lock on its (sealed) data disk. From then on it
//! refuses to start with any other lock: a new lock means new shares, which
//! means a new signer (a reshare or recover into a fresh guest), not an edit.
//!
//! The pinned lock fixes the fee recipient of each validator. Requests that
//! carry a fee recipient are refused unless it matches:
//! `VALIDATOR_REGISTRATION` (whose `pubkey` must be the share's validator or
//! the share itself), Gloas `PROPOSER_PREFERENCES`, and self-built Gloas
//! `EXECUTION_PAYLOAD_ENVELOPE`s. Pre-Gloas blocks are signed as headers, so
//! their fee recipient can't be checked here.
//!
//! A charon v2 proposer config signed by a threshold of the lock's operators
//! (see [`crate::proposer_config`]) can be pinned on top: from then on, with
//! `--proposer-config-fee-recipients` only, its fee recipients replace the
//! lock's; always, registrations and proposer preferences must
//! carry its gas limit, and builder request auths must name one of its
//! builders. It is stored on the data disk, and only a higher signed revision
//! replaces it. The unsigned revision 0 is never pinned.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::lock::{ClusterLock, Located, LockValidator};
use crate::proposer_config::{self, ProposerConfig, Verified};
use crate::signing::{PrepareError, SignBody};
use crate::ssz::Root;

const PINNED_FILE: &str = "cluster-lock.json";
const PINNED_PROPOSER_CONFIG: &str = "proposer-config.json";

#[derive(Clone, Debug)]
pub struct Pins {
    pub lock_hash: Root,
    pub operator_index: usize,
    pub validators: usize,
    located: Located,
    lock: Arc<ClusterLock>,
    data_dir: PathBuf,
    proposer: Arc<RwLock<Option<Arc<ProposerConfig>>>>,
    /// Opt-in: a pinned config's fee recipients replace the lock's. Off by
    /// default, so only a new lock (every operator) changes where fees go.
    config_fee_recipients: Arc<std::sync::atomic::AtomicBool>,
}

/// What offering a signed proposer config did.
#[derive(Debug, PartialEq, Eq)]
pub enum Offer {
    Pinned,
    Unchanged,
}

impl Pins {
    fn from_lock(lock: &ClusterLock, keys: &[[u8; 48]], data_dir: &Path) -> anyhow::Result<Self> {
        lock.verify_aggregate()?;
        let located = lock.locate(keys)?;
        let pins = Self {
            lock_hash: lock.lock_hash,
            operator_index: located.operator_index,
            validators: lock.validators.len(),
            located,
            lock: Arc::new(lock.clone()),
            data_dir: data_dir.to_path_buf(),
            proposer: Arc::default(),
            config_fee_recipients: Arc::default(),
        };
        // A pinned proposer config was verified before it was stored; one that
        // no longer verifies against the same lock means a damaged disk.
        match fs::read(data_dir.join(PINNED_PROPOSER_CONFIG)) {
            Ok(bytes) => match proposer_config::verify(&bytes, lock, pins.operator_index) {
                Ok(Verified::Signed(c)) => {
                    *pins.proposer.write().expect("lock poisoned") = Some(Arc::new(c));
                }
                Ok(Verified::Unsigned { .. }) => {
                    anyhow::bail!("pinned proposer config is unsigned")
                }
                Err(e) => anyhow::bail!("pinned proposer config: {e}"),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(pins)
    }

    /// Lets a pinned proposer config's fee recipients replace the lock's
    /// (`--proposer-config-fee-recipients`). Without it a threshold-signed
    /// config pins gas limits and builders only.
    pub fn allow_config_fee_recipients(&self, on: bool) {
        self.config_fee_recipients
            .store(on, std::sync::atomic::Ordering::Relaxed);
        if let Some(c) = self.proposer_config() {
            self.warn_ignored_fee_recipients(&c);
        }
    }

    fn config_fee_recipients_on(&self) -> bool {
        self.config_fee_recipients
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Warns when the config names fee recipients other than the lock's
    /// while they are not allowed to apply: validator clients rendering the
    /// config would then be refused.
    fn warn_ignored_fee_recipients(&self, c: &ProposerConfig) {
        if self.config_fee_recipients_on() {
            return;
        }
        let differ = self
            .lock
            .validators
            .iter()
            .filter(|v| {
                c.fee_recipient(&v.pubkey)
                    .is_some_and(|f| f != v.fee_recipient)
            })
            .count();
        if differ > 0 {
            tracing::warn!(
                validators = differ,
                revision = c.revision,
                "the pinned proposer config sets fee recipients other than the cluster lock's; they are ignored \
                 (the lock's apply) unless --proposer-config-fee-recipients is on"
            );
        }
    }

    /// The pinned operator-signed proposer config, if any.
    pub fn proposer_config(&self) -> Option<Arc<ProposerConfig>> {
        self.proposer.read().expect("lock poisoned").clone()
    }

    /// Verifies a proposer config against the pinned lock. `Ok(None)` for the
    /// unsigned revision 0, which is never pinned.
    pub fn verify_proposer_config(&self, json: &[u8]) -> Result<Option<ProposerConfig>, String> {
        match proposer_config::verify(json, &self.lock, self.operator_index)? {
            Verified::Signed(c) => Ok(Some(c)),
            Verified::Unsigned { .. } => Ok(None),
        }
    }

    /// Pins a verified signed config (with its JSON) if it is newer than the
    /// pinned one. The same revision hash again is a no-op; a lower revision,
    /// or the same revision with other content, is refused.
    pub fn offer(&self, config: ProposerConfig, json: &[u8]) -> Result<Offer, String> {
        let mut cur = self.proposer.write().expect("lock poisoned");
        if let Some(c) = cur.as_ref() {
            if c.hash == config.hash {
                return Ok(Offer::Unchanged);
            }
            if config.revision <= c.revision {
                return Err(format!(
                    "proposer config revision {} is not newer than the pinned revision {}",
                    config.name(),
                    c.name()
                ));
            }
        }
        write_durable(
            &self.data_dir,
            &self.data_dir.join(PINNED_PROPOSER_CONFIG),
            json,
        )
        .map_err(|e| format!("storing the proposer config: {e}"))?;
        tracing::info!(
            revision = config.revision,
            revision_hash = %format!("0x{}", hex::encode(config.hash)),
            signers = ?config.signers,
            gas_limit = config.gas_limit,
            builders = config.builders.as_ref().map_or(0, |b| b.urls.len()),
            "pinned operator-signed proposer config"
        );
        let config = Arc::new(config);
        *cur = Some(config.clone());
        drop(cur);
        self.warn_ignored_fee_recipients(&config);
        Ok(Offer::Pinned)
    }

    /// At start: offers the proposer config file given on the command line
    /// (or the provisioning disk). Unsigned or older files are logged, not
    /// fatal: a stale file must not stop a signer that holds a newer revision.
    pub fn offer_file(&self, path: &Path) -> anyhow::Result<()> {
        let json = fs::read(path)?;
        match self.verify_proposer_config(&json) {
            Err(e) => anyhow::bail!("{}: {e}", path.display()),
            Ok(None) => tracing::info!(
                path = %path.display(),
                "proposer config is the unsigned revision 0; not pinned (gas limits and builders are not checked)"
            ),
            Ok(Some(c)) => {
                if let Err(e) = self.offer(c, &json) {
                    tracing::warn!(path = %path.display(), error = %e, "proposer config not pinned");
                }
            }
        }
        Ok(())
    }

    /// Loads the pinned lock from `data_dir`, or pins `given` if nothing is
    /// pinned yet. Returns `None` when there is neither.
    pub fn load_or_pin(
        data_dir: &Path,
        given: Option<&Path>,
        keys: &[[u8; 48]],
    ) -> anyhow::Result<Option<Self>> {
        let pinned_path = data_dir.join(PINNED_FILE);
        let pinned = match fs::read(&pinned_path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };

        match (pinned, given) {
            (None, None) => Ok(None),
            (Some(bytes), given) => {
                let lock = ClusterLock::parse(&bytes)
                    .map_err(|e| anyhow::anyhow!("pinned {}: {e}", pinned_path.display()))?;
                if let Some(path) = given {
                    let other = ClusterLock::parse(&fs::read(path)?)
                        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
                    anyhow::ensure!(
                        other.lock_hash == lock.lock_hash,
                        "this signer is pinned to cluster lock 0x{}; {} is 0x{}. \
                         A new lock needs a new signer (reshare or recover into a fresh guest)",
                        hex::encode(lock.lock_hash),
                        path.display(),
                        hex::encode(other.lock_hash)
                    );
                }
                Self::from_lock(&lock, keys, data_dir)
                    .map(Some)
                    .map_err(|e| anyhow::anyhow!("pinned cluster lock: {e}"))
            }
            (None, Some(path)) => {
                let bytes = fs::read(path)?;
                let lock = ClusterLock::parse(&bytes)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
                let pins = Self::from_lock(&lock, keys, data_dir)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
                write_durable(data_dir, &pinned_path, &bytes)?;
                tracing::info!(
                    lock_hash = %format!("0x{}", hex::encode(lock.lock_hash)),
                    operator_index = pins.operator_index,
                    "pinned cluster lock"
                );
                Ok(Some(pins))
            }
        }
    }

    /// The distributed validator's group public key for one of this signer's
    /// shares.
    pub fn validator_of(&self, share: &[u8; 48]) -> Option<[u8; 48]> {
        self.located.by_share.get(share).map(|v| v.pubkey)
    }

    fn validator(&self, share: &[u8; 48]) -> Result<&LockValidator, PrepareError> {
        self.located.by_share.get(share).ok_or_else(|| {
            PrepareError::Refused("key is not a share in the pinned cluster lock".into())
        })
    }

    /// Refuses a request whose fee recipient differs from the pinned lock, or
    /// a registration whose pubkey is neither the validator's nor this share.
    pub fn check(&self, share: &[u8; 48], body: &SignBody) -> Result<(), PrepareError> {
        let v = self.validator(share)?;
        let pc = self.proposer_config();
        let config_fee = pc
            .as_ref()
            .filter(|_| self.config_fee_recipients_on())
            .and_then(|c| c.fee_recipient(&v.pubkey));
        let (want_fee, source) = match config_fee {
            Some(f) => (f, "pinned proposer config's"),
            None => (v.fee_recipient, "cluster lock's"),
        };
        let fee_recipient = |kind: &str, got: &[u8; 20]| {
            if *got == want_fee {
                Ok(())
            } else {
                Err(PrepareError::Refused(format!(
                    "{kind} fee recipient 0x{} is not the {source} 0x{}",
                    hex::encode(got),
                    hex::encode(want_fee)
                )))
            }
        };
        let gas_limit = |kind: &str, got: u64| match &pc {
            Some(c) if got != c.gas_limit => Err(PrepareError::Refused(format!(
                "{kind} gas limit {got} is not the pinned proposer config's {} (revision {})",
                c.gas_limit, c.revision
            ))),
            _ => Ok(()),
        };
        match body {
            SignBody::ValidatorRegistration {
                validator_registration: r,
            } => {
                // A DV's validator client only knows its share, so it puts the
                // share in `pubkey`; charon registers with the lock's own
                // registration instead. Accept either, with the lock's fee
                // recipient.
                if r.pubkey.0 != v.pubkey && r.pubkey.0 != *share {
                    return Err(PrepareError::Refused(format!(
                        "VALIDATOR_REGISTRATION for 0x{}, but this share belongs to 0x{}",
                        hex::encode(r.pubkey.0),
                        hex::encode(v.pubkey)
                    )));
                }
                fee_recipient("VALIDATOR_REGISTRATION", &r.fee_recipient.0)?;
                gas_limit("VALIDATOR_REGISTRATION", r.gas_limit.0)
            }
            SignBody::ProposerPreferences {
                proposer_preferences: p,
                ..
            } => {
                fee_recipient("PROPOSER_PREFERENCES", &p.data.fee_recipient.0)?;
                gas_limit("PROPOSER_PREFERENCES", p.data.target_gas_limit.0)
            }
            // The auth's data is the builder's URL (builder-specs Gloas).
            SignBody::BuilderRequestAuth {
                builder_request_auth: a,
            } => match &pc {
                None => Ok(()),
                Some(c) => {
                    let url = std::str::from_utf8(&a.data.data.0).unwrap_or("");
                    let listed = c
                        .builders
                        .as_ref()
                        .is_some_and(|b| b.urls.iter().any(|u| u == url));
                    if listed {
                        Ok(())
                    } else {
                        Err(PrepareError::Refused(format!(
                            "BUILDER_REQUEST_AUTH for builder {url:?}, which the pinned proposer config (revision {}) does not list",
                            c.revision
                        )))
                    }
                }
            },
            SignBody::ExecutionPayloadEnvelope {
                execution_payload_envelope: e,
                ..
            } => fee_recipient(
                "EXECUTION_PAYLOAD_ENVELOPE",
                &e.data.payload.fee_recipient.0,
            ),
            _ => Ok(()),
        }
    }
}

/// Writes `path` via a temporary file, fsyncing the file and the directory.
pub(crate) fn write_durable(dir: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::testlock::{Spec, build, secret};
    use crate::signing::SignRequest;
    use serde_json::{Value, json};

    const FR: [u8; 20] = [0x11; 20];

    fn spec() -> Spec {
        Spec {
            threshold: 3,
            validators: vec![(FR, (0..4).map(secret).collect())],
        }
    }

    fn hx(b: &[u8]) -> String {
        format!("0x{}", hex::encode(b))
    }

    fn body(v: Value) -> SignBody {
        serde_json::from_value::<SignRequest>(v).unwrap().body
    }

    fn example(name: &str) -> Value {
        let all: Value = serde_json::from_str(include_str!(
            "../tests/vectors/web3signer-gloas-examples.json"
        ))
        .unwrap();
        let mut v = all["examples"][name].clone();
        // Web3Signer's envelope example has a 262-byte logs_bloom.
        if let Some(p) = v.pointer_mut("/execution_payload_envelope/data/payload/logs_bloom") {
            *p = hx(&[0u8; 256]).into();
        }
        v
    }

    #[test]
    fn pins_once_and_refuses_another_lock() {
        let s = spec();
        let key = s.validators[0].1[1].public_key();
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("lock.json");
        std::fs::write(&lock_path, build(&s)).unwrap();
        let data = dir.path().join("data");

        assert!(Pins::load_or_pin(&data, None, &[key]).unwrap().is_none());
        let pins = Pins::load_or_pin(&data, Some(&lock_path), &[key])
            .unwrap()
            .unwrap();
        assert_eq!(pins.operator_index, 1);
        assert!(data.join(PINNED_FILE).exists());

        // Restarts: without the flag, or with the same lock.
        assert!(Pins::load_or_pin(&data, None, &[key]).unwrap().is_some());
        assert!(
            Pins::load_or_pin(&data, Some(&lock_path), &[key])
                .unwrap()
                .is_some()
        );

        // A different lock (another fee recipient) is refused.
        let mut other = spec();
        other.validators[0].0 = [0x99; 20];
        let other_path = dir.path().join("other.json");
        std::fs::write(&other_path, build(&other)).unwrap();
        let e = Pins::load_or_pin(&data, Some(&other_path), &[key])
            .unwrap_err()
            .to_string();
        assert!(e.contains("pinned"), "{e}");

        // A key that isn't in the pinned lock is refused.
        assert!(Pins::load_or_pin(&data, None, &[secret(77).public_key()]).is_err());
    }

    /// A pinned operator-signed proposer config (charon-made fixtures)
    /// replaces the lock's fee recipients and pins gas limit and builders;
    /// revision 0 never pins, and revisions only move forward.
    #[test]
    fn pins_signed_proposer_configs() {
        let v =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/proposer-config");
        let lock_json = std::fs::read(v.join("cluster-lock.json")).unwrap();
        let lock: Value = serde_json::from_slice(&lock_json).unwrap();
        let share = |i: usize| -> [u8; 48] {
            let s = lock["distributed_validators"][i]["public_shares"][0]
                .as_str()
                .unwrap();
            hex::decode(&s[2..]).unwrap().try_into().unwrap()
        };
        let dv = |i: usize| lock["distributed_validators"][i]["distributed_public_key"].clone();
        let keys: Vec<[u8; 48]> = (0..3).map(share).collect();
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("lock.json");
        std::fs::write(&lock_path, &lock_json).unwrap();
        let pins = Pins::load_or_pin(dir.path(), Some(&lock_path), &keys)
            .unwrap()
            .unwrap();
        let file = |name: &str| std::fs::read(v.join(name)).unwrap();
        let offer = |name: &str| {
            let json = file(name);
            let c = pins.verify_proposer_config(&json).unwrap().expect("signed");
            pins.offer(c, &json)
        };

        let dead = [0u8; 18]
            .iter()
            .chain(&[0xde, 0xad])
            .copied()
            .collect::<Vec<u8>>();
        let dead: [u8; 20] = dead.try_into().unwrap();
        let reg = |i: usize, fee: [u8; 20], gas: &str| {
            body(
                json!({"type": "VALIDATOR_REGISTRATION", "validator_registration": {
                "fee_recipient": hx(&fee), "gas_limit": gas, "timestamp": "1764115200",
                "pubkey": dv(i)}}),
            )
        };
        let prefs = |fee: [u8; 20], gas: &str| {
            let mut b = example("PROPOSER_PREFERENCES (GLOAS)");
            b["proposer_preferences"]["data"]["fee_recipient"] = hx(&fee).into();
            b["proposer_preferences"]["data"]["target_gas_limit"] = gas.into();
            body(b)
        };
        let auth = |url: &str| {
            let mut b = example("BUILDER_REQUEST_AUTH (GLOAS)");
            b["builder_request_auth"]["data"]["data"] = hx(url.as_bytes()).into();
            body(b)
        };

        // Nothing pinned: the lock's fee recipient, any gas limit and builder.
        assert!(pins.check(&share(0), &reg(0, dead, "30000000")).is_ok());
        assert!(
            pins.check(&share(0), &auth("https://anything.example"))
                .is_ok()
        );

        // Revision 0 is unsigned and never pins.
        assert!(
            pins.verify_proposer_config(&file("rev0.node0.json"))
                .unwrap()
                .is_none()
        );
        pins.offer_file(&v.join("rev0.node0.json")).unwrap();
        assert!(pins.proposer_config().is_none());

        // Revision 1 (60M gas, no builders).
        assert_eq!(offer("rev1.node0.json"), Ok(Offer::Pinned));
        assert_eq!(offer("rev1.node0.json"), Ok(Offer::Unchanged));
        assert!(pins.check(&share(0), &reg(0, dead, "60000000")).is_ok());
        let e = pins
            .check(&share(0), &reg(0, dead, "200000000"))
            .unwrap_err();
        assert!(e.to_string().contains("gas limit 200000000"), "{e}");
        assert!(pins.check(&share(0), &prefs(dead, "60000000")).is_ok());
        assert!(pins.check(&share(0), &prefs(dead, "30000000")).is_err());
        assert!(
            pins.check(&share(0), &prefs([0x66; 20], "60000000"))
                .is_err()
        );
        // No builders listed: every builder request auth is refused.
        assert!(
            pins.check(&share(0), &auth("https://builder-a.example.org"))
                .is_err()
        );
        // Charon's own create-cluster revision 1 has another hash: refused.
        assert!(
            offer("rev1-create.node0.json")
                .unwrap_err()
                .contains("not newer")
        );

        // Revision 2: validator 1 pays 0x11..11, 200M gas, two builders.
        assert_eq!(offer("rev2.node0.json"), Ok(Offer::Pinned));
        // By default the config's fee recipients don't apply: the lock's do.
        assert!(pins.check(&share(1), &reg(1, dead, "200000000")).is_ok());
        let e = pins
            .check(&share(1), &reg(1, [0x11; 20], "200000000"))
            .unwrap_err();
        assert!(e.to_string().contains("cluster lock's"), "{e}");
        // Opted in (--proposer-config-fee-recipients), they replace the lock's.
        pins.allow_config_fee_recipients(true);
        assert!(
            pins.check(&share(1), &reg(1, [0x11; 20], "200000000"))
                .is_ok()
        );
        let e = pins
            .check(&share(1), &reg(1, dead, "200000000"))
            .unwrap_err();
        assert!(e.to_string().contains("pinned proposer config's"), "{e}");
        assert!(pins.check(&share(0), &reg(0, dead, "200000000")).is_ok());
        assert!(
            pins.check(&share(0), &auth("https://builder-b.example.org/v1"))
                .is_ok()
        );
        assert!(
            pins.check(&share(0), &auth("https://builder-c.example.org"))
                .is_err()
        );
        // Never back to a lower revision.
        assert!(offer("rev1.node0.json").unwrap_err().contains("not newer"));

        // Stored on the data disk: a restart keeps revision 2.
        let again = Pins::load_or_pin(dir.path(), None, &keys).unwrap().unwrap();
        assert_eq!(again.proposer_config().unwrap().revision, 2);
        // A stale file at start is logged, not fatal, and changes nothing.
        again.offer_file(&v.join("rev1.node0.json")).unwrap();
        assert_eq!(again.proposer_config().unwrap().revision, 2);
        // An invalid one is an error.
        assert!(
            again
                .offer_file(&v.join("rev3-two-sigs.pubkeys.json"))
                .is_err()
        );
    }

    #[test]
    fn checks_fee_recipients() {
        let s = spec();
        let key = s.validators[0].1[0].public_key();
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("lock.json");
        let json = build(&s);
        std::fs::write(&lock_path, &json).unwrap();
        let pins = Pins::load_or_pin(dir.path(), Some(&lock_path), &[key])
            .unwrap()
            .unwrap();
        let dv: Value = serde_json::from_slice(&json).unwrap();
        let dv_pubkey = dv["distributed_validators"][0]["distributed_public_key"].clone();

        let reg = |fr: [u8; 20], pk: Value| {
            body(
                json!({"type": "VALIDATOR_REGISTRATION", "validator_registration": {
                "fee_recipient": hx(&fr), "gas_limit": "60000000", "timestamp": "1764115200",
                "pubkey": pk}}),
            )
        };
        assert!(pins.check(&key, &reg(FR, dv_pubkey.clone())).is_ok());
        assert!(
            pins.check(&key, &reg([0x66; 20], dv_pubkey.clone()))
                .is_err()
        );
        assert!(pins.check(&key, &reg(FR, hx(&[0x31; 48]).into())).is_err());
        // The share itself, as a DV's validator client sends it.
        assert!(pins.check(&key, &reg(FR, hx(&key).into())).is_ok());
        assert!(pins.check(&key, &reg([0x66; 20], hx(&key).into())).is_err());
        // Another operator's share of the same validator is refused.
        let other = s.validators[0].1[1].public_key();
        assert!(pins.check(&key, &reg(FR, hx(&other).into())).is_err());

        let mut prefs = example("PROPOSER_PREFERENCES (GLOAS)");
        assert!(pins.check(&key, &body(prefs.clone())).is_err());
        prefs["proposer_preferences"]["data"]["fee_recipient"] = hx(&FR).into();
        assert!(pins.check(&key, &body(prefs)).is_ok());

        let mut env = example("EXECUTION_PAYLOAD_ENVELOPE (GLOAS)");
        assert!(pins.check(&key, &body(env.clone())).is_err());
        env["execution_payload_envelope"]["data"]["payload"]["fee_recipient"] = hx(&FR).into();
        assert!(pins.check(&key, &body(env)).is_ok());

        // Duties without a fee recipient pass through.
        assert!(
            pins.check(&key, &body(example("PAYLOAD_ATTESTATION_MESSAGE (GLOAS)")))
                .is_ok()
        );
        // A key not in the lock is refused outright.
        assert!(
            pins.check(&secret(77).public_key(), &reg(FR, dv_pubkey))
                .is_err()
        );
    }
}
