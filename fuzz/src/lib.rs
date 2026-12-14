// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What several fuzz targets share: reading the input byte by byte, a fixed
//! pool of test keys, and a key log built from the input as a program, with
//! every entry signed by a pool key so the rules behind the signature check
//! are reached.

use id_core::log::{
    replay, Binding, BindingCheck, Commitment, Entry, Genesis, Kind, LogError, Op, State, DOMAIN,
    VERSION,
};
use id_core::{to_cbor, Digest, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use id_eth::{EthBinding, EthKey, SCHEME};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use serde_bytes::ByteBuf;
use std::sync::{Arc, OnceLock};

/// How many keys the pool holds.
pub const KEYS: usize = 8;

/// The input, read one byte at a time. It reads zeros once it has run out.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Starts at the first byte of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Reader(data)
    }

    /// The next byte, or zero at the end.
    pub fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }

    /// True when every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Up to `n` of the bytes left.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        head
    }

    /// Every byte left.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

/// Eight Ed25519 keys, the same on every run.
pub fn keys() -> &'static [StoredKey] {
    static POOL: OnceLock<Vec<StoredKey>> = OnceLock::new();
    POOL.get_or_init(|| {
        let memory = MemoryKeyStore::new();
        let handles: Vec<_> = (1..=KEYS as u8)
            .map(|n| {
                memory
                    .insert_ed25519_seed(&format!("k{n}"), &[n; 32])
                    .expect("seed")
            })
            .collect();
        let memory: Arc<dyn KeyStore> = Arc::new(memory);
        handles
            .into_iter()
            .map(|h| StoredKey::open(memory.clone(), h).expect("key"))
            .collect()
    })
}

/// Pool key `b`, counted round the pool.
pub fn key(b: u8) -> &'static StoredKey {
    &keys()[usize::from(b) % KEYS]
}

/// Two wallets, the same on every run.
pub fn wallets() -> &'static [EthKey] {
    static POOL: OnceLock<Vec<EthKey>> = OnceLock::new();
    POOL.get_or_init(|| vec![EthKey::from_seed(&[1; 32]), EthKey::from_seed(&[2; 32])])
}

/// The binding checks every built log is verified with.
pub fn checks() -> [&'static dyn BindingCheck; 1] {
    [&EthBinding]
}

/// A test principal's ID.
pub fn name(b: u8) -> PrincipalId {
    PrincipalId::new(format!("iso:test:{}", b % 4)).expect("test name")
}

/// Commitments read from two bytes: one bit per pool key under the device
/// role, then one bit per pool key under the recovery role.
pub fn commitments(r: &mut Reader<'_>) -> Vec<Commitment> {
    let (device, recovery) = (r.byte(), r.byte());
    let mut out = Vec::new();
    for (i, k) in keys().iter().enumerate() {
        if device >> i & 1 == 1 {
            out.push(Commitment::device(&k.public_key()));
        }
        if recovery >> i & 1 == 1 {
            out.push(Commitment::recovery(&k.public_key()));
        }
    }
    out
}

fn ops(r: &mut Reader<'_>, id: Option<&PrincipalId>) -> Vec<Op> {
    (0..r.byte() % 4)
        .map(|_| {
            let b = r.byte();
            let pick = b >> 3;
            let k = key(pick).public_key();
            match b % 8 {
                0 | 1 => Op::add(k),
                2 => Op::AddKey {
                    key: k,
                    enc: Some(ByteBuf::from(vec![b; usize::from(pick)])),
                },
                3 => Op::RemoveKey(k),
                4 => {
                    // A wallet's proof over this log's ID, or over another.
                    let wallet = &wallets()[usize::from(pick & 1)];
                    let own = id.filter(|_| pick & 2 == 0).cloned();
                    let mut binding: Binding = wallet.bind(&own.unwrap_or_else(|| name(pick)));
                    if pick & 4 != 0 {
                        binding.scheme = "other".to_string();
                    }
                    Op::Bind(binding)
                }
                5 => Op::Unbind(if pick & 1 == 0 { SCHEME } else { "other" }.to_string()),
                6 => Op::SetController(name(pick)),
                // A key of the wrong length for its scheme.
                _ => Op::add(PublicKey {
                    alg: KeyAlg::P256,
                    bytes: k.bytes,
                }),
            }
        })
        .collect()
}

/// A log built by [`build_log`].
pub struct Built {
    /// The entries that verified, oldest first. Never empty.
    pub entries: Vec<Signed>,
    /// What they replay to.
    pub state: State,
    /// How many entries the input asked for and the rules refused.
    pub refused: usize,
}

/// The position a refusal names, where it names one.
pub fn position(error: &LogError) -> Option<u64> {
    match error {
        LogError::Malformed(n)
        | LogError::BadSignature(n)
        | LogError::BrokenChain(n)
        | LogError::NotCommitted(n)
        | LogError::Reused(n)
        | LogError::RecoveryChanged(n)
        | LogError::Binding(n) => Some(*n),
        LogError::GenesisSigner => Some(0),
        _ => None,
    }
}

/// Builds a key log from the input: up to `steps` entries are tried, each
/// signed by a pool key, and the ones the rules accept are kept. Most
/// entries follow the one before; a few break the chain on purpose. A
/// refused entry must be refused at its own position, with every entry
/// before it still accepted. `None` when no first entry verified.
pub fn build_log(r: &mut Reader<'_>, steps: usize) -> Option<Built> {
    let checks = checks();
    let mut entries: Vec<Signed> = Vec::new();
    let mut state: Option<State> = None;
    let mut refused = 0;
    for _ in 0..steps {
        if r.is_empty() {
            break;
        }
        let n = entries.len() as u64;
        let flags = r.byte();
        let head = state.as_ref().map(|s| s.head);
        let genesis = Genesis {
            kind: [Kind::Person, Kind::Agent, Kind::App][usize::from(flags % 3)],
            controller: (flags & 8 != 0).then(|| name(flags >> 4)),
            nonce: [flags; 16],
        };
        let at = match (r.byte(), state.as_ref().map_or(1_000, |s| s.at)) {
            (0xff, before) => before.saturating_sub(1),
            (step, before) => before + u64::from(step),
        };
        let entry = Entry {
            version: if flags == 0xff { 2 } else { VERSION },
            seq: n + u64::from(flags == 0xfe),
            prev: match flags {
                0xfd => Some(Digest::from_bytes([0; 32])),
                0xfc => None,
                _ => head,
            },
            genesis: ((n == 0) != (flags == 0xfb)).then_some(genesis),
            ops: ops(r, state.as_ref().map(|s| &s.id)),
            next: commitments(r),
            at,
        };
        let signer: &dyn Signer = key(r.byte());
        let payload = to_cbor(&entry).expect("an entry encodes");
        let signed = Signed::seal(DOMAIN, payload, signer).expect("a pool key signs");
        entries.push(signed);
        match replay(&entries, &checks) {
            Ok(next) => {
                assert_eq!(next.seq, n);
                state = Some(next);
            }
            Err(error) => {
                assert_eq!(position(&error), Some(n), "{error}");
                entries.pop();
                refused += 1;
            }
        }
    }
    let state = state?;
    Some(Built {
        entries,
        state,
        refused,
    })
}

/// Splits input into parts, each preceded by a two-byte big-endian length.
pub fn parts(mut data: &[u8], max: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while out.len() < max && data.len() >= 2 {
        let n = usize::from(u16::from_be_bytes([data[0], data[1]]));
        let end = (2 + n).min(data.len());
        out.push(&data[2..end]);
        data = &data[end..];
    }
    out
}
