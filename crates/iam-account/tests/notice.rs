// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The signed notice of a new computer: checked against the key log, and each join shown once.

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, managed, Handover, Joining,
};
use iam_account::notice::{
    self, joins, verify_notice, Join, JoinId, Notice, NoticeError, Shown, SignedNotice,
};
use iam_account::{sign_out_entry, JoinWay};
use id_core::log::{self, Commitment, Kind, Log, Op, Role};
use id_core::{to_cbor, Digest, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use serde::Serialize;
use std::cell::Cell;
use std::sync::Arc;

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

/// An email account: the first computer's genesis entry at 100, then the
/// entry at 110 that commits the email login's first managed key. The keys
/// held are the ones that may sign the next entry.
struct World {
    store: Arc<dyn KeyStore>,
    log: Log,
    /// The first computer's device key.
    first: StoredKey,
    /// The first computer's current rotation key.
    rot: StoredKey,
    /// The recovery kit's current key.
    kit: StoredKey,
    /// The email login's current managed key.
    managed: StoredKey,
    /// How many keys were made, so that each gets a label of its own.
    made: Cell<usize>,
}

fn email_account() -> World {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(d1.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&r1), rec], 100, &d1).expect("new");
    let (r2, m1) = (key(&store, "r2"), key(&store, "m1"));
    let next = vec![dev(&r2), managed(fp(&m1)), rec];
    commit_managed_entry(&mut log, fp(&m1), next, 110, &r1, &[]).expect("commit");
    World {
        store,
        log,
        first: d1,
        rot: r2,
        kit,
        managed: m1,
        made: Cell::new(0),
    }
}

impl World {
    fn key(&self, label: &str) -> StoredKey {
        let n = self.made.get() + 1;
        self.made.set(n);
        key(&self.store, &format!("{label}-{n}"))
    }

    /// The email login lets `device` in with the email code. Returns the
    /// new computer's rotation key.
    fn join_by_email(&mut self, device: &StoredKey, at: u64) -> StoredKey {
        let rotation = self.key("rotation");
        let then = self.key("managed");
        let keys = Handover {
            now: fp(&self.managed),
            then: fp(&then),
        };
        let next = admission_next(self.log.state(), keys, fp(&rotation));
        let joining = Joining {
            key: device.public_key(),
            rotation: fp(&rotation),
        };
        admit_entry(&mut self.log, joining, keys, next, at, &self.managed, &[]).expect("admit");
        self.managed = then;
        rotation
    }

    /// The recovery kit lets `device` in, and commits the kit's next key
    /// in place of its own. Returns the new computer's rotation key.
    fn join_by_kit(&mut self, device: &StoredKey, at: u64) -> StoredKey {
        let rotation = self.key("rotation");
        let kit = self.key("kit");
        let mut next = self.log.state().next.clone();
        next.retain(|c| c.key != fp(&self.kit));
        next.push(Commitment::recovery(&kit.public_key()));
        next.push(dev(&rotation));
        let ops = vec![Op::add(device.public_key())];
        self.log
            .append(ops, next, at, &self.kit, &[])
            .expect("kit adds");
        self.kit = kit;
        rotation
    }

    /// The first computer approves `device` with its rotation key, and
    /// commits its own next one. Returns the new computer's rotation key.
    fn join_by_approval(&mut self, device: &StoredKey, at: u64) -> StoredKey {
        let rotation = self.key("rotation");
        let rot = self.key("rot");
        let mut next = self.log.state().next.clone();
        next.retain(|c| c.key != fp(&self.rot));
        next.push(dev(&rot));
        next.push(dev(&rotation));
        let ops = vec![Op::add(device.public_key())];
        self.log
            .append(ops, next, at, &self.rot, &[])
            .expect("approval adds");
        self.rot = rot;
        rotation
    }

    /// The computer with `device` signs itself out with its rotation key.
    fn sign_out(&mut self, device: &StoredKey, rotation: &StoredKey, at: u64) {
        let mut next = self.log.state().next.clone();
        next.retain(|c| c.key != fp(rotation));
        sign_out_entry(&mut self.log, &device.public_key(), next, at, rotation, &[])
            .expect("sign out");
    }

    /// The digest of the entry at `seq`.
    fn entry(&self, seq: usize) -> Digest {
        self.log.entries()[seq].id(log::DOMAIN)
    }
}

/// The signed notice of `computer`'s latest join, by `way`.
fn tell(log: &Log, computer: &StoredKey, way: JoinWay, by: &dyn Signer) -> SignedNotice {
    Notice::of(log, &computer.public_key(), way)
        .expect("notice")
        .sign(by)
        .expect("sign")
}

/// A notice with any fields, as a careless or hostile sender might make.
fn claim(
    log: &Log,
    seq: u64,
    entry: Digest,
    computer: &PublicKey,
    way: JoinWay,
    by: &dyn Signer,
) -> SignedNotice {
    Notice {
        version: notice::VERSION,
        account: log.id().clone(),
        seq,
        entry,
        computer: computer.clone(),
        way,
    }
    .sign(by)
    .expect("sign")
}

/// The notice payload with its fields as plain values, to build payloads
/// the notice type itself would never write.
#[derive(Serialize)]
struct RawNotice {
    v: u8,
    acct: PrincipalId,
    seq: u64,
    entry: Digest,
    key: PublicKey,
    way: u8,
}

impl RawNotice {
    fn of(n: &Notice) -> Self {
        RawNotice {
            v: n.version,
            acct: n.account.clone(),
            seq: n.seq,
            entry: n.entry,
            key: n.computer.clone(),
            way: match n.way {
                JoinWay::EmailCode => 1,
                JoinWay::RecoveryKit => 2,
                JoinWay::Approval => 3,
            },
        }
    }

    fn seal(&self, by: &dyn Signer) -> Signed {
        Signed::seal(notice::DOMAIN, to_cbor(self).expect("encode"), by).expect("seal")
    }
}

#[test]
fn a_join_by_email_code_is_listed_with_its_entry() {
    let mut w = email_account();
    assert!(joins(&w.log).is_empty(), "the first computer is not a join");
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);

    let all = joins(&w.log);
    assert_eq!(all.len(), 1);
    let join = &all[0];
    assert_eq!(join.computer, d2.public_key());
    assert_eq!(join.seq, 2);
    assert_eq!(join.entry, w.entry(2));
    assert_eq!(join.at, 120);
    assert_eq!(
        join.signed_by,
        Role::Device,
        "the managed key is a device key"
    );
    assert!(join.fits(JoinWay::EmailCode));
    assert!(join.fits(JoinWay::Approval));
    assert!(!join.fits(JoinWay::RecoveryKit));
    assert_eq!(
        join.id(),
        JoinId {
            entry: w.entry(2),
            key: d2.public_key().fingerprint(),
        }
    );
    assert!(all.iter().all(|j| j.computer != w.first.public_key()));
}

#[test]
fn a_notice_from_either_computer_verifies_against_the_log() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);

    let own = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let told = verify_notice(&w.log, &own).expect("the new computer's notice");
    assert!(told.by_itself);
    assert_eq!(told.teller, d2.public_key());
    assert_eq!(told.way, JoinWay::EmailCode);
    assert!(told.still_in);
    assert_eq!(told.join, joins(&w.log)[0]);
    assert_eq!(own.signer(), &d2.public_key());

    let other = tell(&w.log, &d2, JoinWay::EmailCode, &w.first);
    let told = verify_notice(&w.log, &other).expect("the first computer's notice");
    assert!(!told.by_itself);
    assert_eq!(told.teller, w.first.public_key());
    assert!(told.still_in);

    // The same join by the same way: one ID, whoever signed it.
    assert_eq!(own.id(), other.id());
    assert_eq!(own.notice().join_id(), other.notice().join_id());
    assert_eq!(own.notice().join_id(), told.join.id());
    assert_ne!(own, other, "the signatures differ");
    // Another way is another notice of the same join.
    let approval = tell(&w.log, &d2, JoinWay::Approval, &d2);
    assert_ne!(approval.id(), own.id());
    assert_eq!(approval.notice().join_id(), own.notice().join_id());
}

#[test]
fn a_notice_round_trips_through_bytes_and_envelopes() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &w.first);

    let bytes = signed.to_bytes().expect("encode");
    let back = SignedNotice::from_bytes(&bytes).expect("decode");
    assert_eq!(back, signed);
    assert_eq!(back.id(), signed.id());
    assert_eq!(back.to_bytes().expect("encode"), bytes);
    assert_eq!(verify_notice(&w.log, &back), verify_notice(&w.log, &signed));

    let opened = SignedNotice::from_envelope(signed.envelope().clone()).expect("envelope");
    assert_eq!(opened, signed);
    assert_eq!(opened.id(), signed.envelope().id(notice::DOMAIN));

    // A payload written field by field reads as the same notice.
    let raw = RawNotice::of(signed.notice()).seal(&w.first);
    assert_eq!(raw.payload(), signed.envelope().payload());
    let read = SignedNotice::from_envelope(raw).expect("same fields");
    assert_eq!(read.notice(), signed.notice());
    assert_eq!(read.id(), signed.id());
}

#[test]
fn bytes_that_are_not_a_notice_are_malformed() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let bytes = signed.to_bytes().expect("encode");

    let malformed = Err(NoticeError::Malformed);
    assert_eq!(SignedNotice::from_bytes(b"not a notice"), malformed);
    assert_eq!(SignedNotice::from_bytes(&[]), malformed);
    assert_eq!(
        SignedNotice::from_bytes(&bytes[..bytes.len() - 1]),
        malformed
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(SignedNotice::from_bytes(&longer), malformed);

    // An envelope whose payload is not a notice at all.
    let entry = w.log.entries()[2].clone();
    assert_eq!(SignedNotice::from_envelope(entry), malformed);

    // Another version, and ways this version does not know.
    let mut raw = RawNotice::of(signed.notice());
    raw.v = notice::VERSION + 1;
    assert_eq!(SignedNotice::from_envelope(raw.seal(&d2)), malformed);
    for way in [0, 4, 9, 255] {
        let mut raw = RawNotice::of(signed.notice());
        raw.way = way;
        assert_eq!(
            SignedNotice::from_envelope(raw.seal(&d2)),
            malformed,
            "way {way}"
        );
    }
    // A key of the wrong length.
    let mut raw = RawNotice::of(signed.notice());
    raw.key.bytes.pop();
    assert_eq!(SignedNotice::from_envelope(raw.seal(&d2)), malformed);
}

#[test]
fn a_notice_with_a_bad_signature_or_about_another_account_is_refused() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);

    // The same payload signed under the log's domain reads as a notice
    // but does not verify as one.
    let payload = signed.envelope().payload().to_vec();
    let elsewhere = Signed::seal(log::DOMAIN, payload, &d2).expect("seal");
    let wrong = SignedNotice::from_envelope(elsewhere).expect("decodes");
    assert_eq!(
        verify_notice(&w.log, &wrong),
        Err(NoticeError::BadSignature)
    );

    // A notice from another account's log.
    let mut v = email_account();
    let e2 = v.key("e2");
    v.join_by_email(&e2, 120);
    let theirs = tell(&v.log, &e2, JoinWay::EmailCode, &e2);
    verify_notice(&v.log, &theirs).expect("fine for its own account");
    assert_eq!(
        verify_notice(&w.log, &theirs),
        Err(NoticeError::OtherAccount)
    );
}

#[test]
fn a_notice_ahead_of_the_log_held_waits_for_the_log() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let signed = tell(&w.log, &d3, JoinWay::EmailCode, &d3);
    assert_eq!(signed.notice().seq, 3);

    // This computer has read only up to entry 2.
    let entries = w.log.entries();
    let behind = Log::open(entries[..3].to_vec(), &[]).expect("open");
    assert_eq!(
        verify_notice(&behind, &signed),
        Err(NoticeError::AheadOfLog { have: 2, want: 3 })
    );
    let further_behind = Log::open(entries[..1].to_vec(), &[]).expect("open");
    assert_eq!(
        verify_notice(&further_behind, &signed),
        Err(NoticeError::AheadOfLog { have: 0, want: 3 })
    );
    // Once it reads the rest, the notice holds.
    let caught_up = Log::open(entries.to_vec(), &[]).expect("open");
    let told = verify_notice(&caught_up, &signed).expect("verifies");
    assert_eq!(told.join.seq, 3);
}

#[test]
fn a_notice_naming_another_entry_is_refused() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let d2_key = d2.public_key();

    // The right position, a digest the log does not hold there.
    let made_up = Digest::from_bytes([7; 32]);
    let signed = claim(&w.log, 2, made_up, &d2_key, JoinWay::EmailCode, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::OtherEntry));
    // The entry's digest, at another position.
    let signed = claim(&w.log, 3, w.entry(2), &d2_key, JoinWay::EmailCode, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::OtherEntry));
    let signed = claim(&w.log, 1, w.entry(2), &d2_key, JoinWay::EmailCode, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::OtherEntry));
    // The right entry fits.
    let signed = claim(&w.log, 2, w.entry(2), &d2_key, JoinWay::EmailCode, &d2);
    verify_notice(&w.log, &signed).expect("the right entry");
}

#[test]
fn a_notice_about_an_entry_that_does_not_add_the_key_is_refused() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let way = JoinWay::EmailCode;

    // Entry 2 added d2, not d3.
    let signed = claim(&w.log, 2, w.entry(2), &d3.public_key(), way, &d3);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotAJoin));
    // The first computer did not join: it made the account.
    let first = w.first.public_key();
    let signed = claim(&w.log, 0, w.entry(0), &first, way, &w.first);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotAJoin));
    // Entry 1 adds no key at all.
    let signed = claim(&w.log, 1, w.entry(1), &first, way, &w.first);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotAJoin));

    // No notice can be made for a key that never joined.
    let stranger = w.key("stranger").public_key();
    assert_eq!(
        Notice::of(&w.log, &stranger, way),
        Err(NoticeError::NotAJoin)
    );
    assert_eq!(Notice::of(&w.log, &first, way), Err(NoticeError::NotAJoin));
}

#[test]
fn the_way_must_fit_the_key_that_signed_the_entry() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_kit(&d3, 130);
    let (d2_key, d3_key) = (d2.public_key(), d3.public_key());

    // A device-signed entry was not the recovery kit.
    let signed = claim(&w.log, 2, w.entry(2), &d2_key, JoinWay::RecoveryKit, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::WrongWay));
    assert_eq!(
        Notice::of(&w.log, &d2_key, JoinWay::RecoveryKit),
        Err(NoticeError::WrongWay)
    );
    // A recovery-signed entry was neither the email code nor an approval.
    for way in [JoinWay::EmailCode, JoinWay::Approval] {
        let signed = claim(&w.log, 3, w.entry(3), &d3_key, way, &d3);
        assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::WrongWay));
        assert_eq!(Notice::of(&w.log, &d3_key, way), Err(NoticeError::WrongWay));
    }
}

#[test]
fn only_a_device_key_the_account_had_then_can_tell() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let way = JoinWay::EmailCode;

    let stranger = w.key("stranger");
    let signed = tell(&w.log, &d2, way, &stranger);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    // A rotation key signs log entries, not notices.
    let signed = tell(&w.log, &d2, way, &w.rot);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    let signed = tell(&w.log, &d2, way, &w.managed);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    // d3 joined only after d2 did, so it cannot vouch for d2's join.
    let signed = tell(&w.log, &d2, way, &d3);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    // But d2 can tell of d3.
    let signed = tell(&w.log, &d3, way, &d2);
    let told = verify_notice(&w.log, &signed).expect("d2 was in by then");
    assert!(!told.by_itself);
}

#[test]
fn a_join_by_the_recovery_kit_fits_only_the_kit() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_kit(&d2, 125);

    let all = joins(&w.log);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].signed_by, Role::Recovery);
    assert_eq!((all[0].seq, all[0].at), (2, 125));
    assert!(all[0].fits(JoinWay::RecoveryKit));
    assert!(!all[0].fits(JoinWay::EmailCode));
    assert!(!all[0].fits(JoinWay::Approval));

    let signed = tell(&w.log, &d2, JoinWay::RecoveryKit, &w.first);
    let told = verify_notice(&w.log, &signed).expect("kit");
    assert_eq!(told.way, JoinWay::RecoveryKit);
    assert_eq!(told.join.signed_by, Role::Recovery);
    assert!(told.still_in);
}

#[test]
fn a_join_approved_by_a_computer_fits_approval_and_the_email_code() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_approval(&d2, 125);

    let all = joins(&w.log);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].signed_by, Role::Device);
    assert!(all[0].fits(JoinWay::Approval));
    assert!(
        all[0].fits(JoinWay::EmailCode),
        "the log cannot tell them apart"
    );
    assert!(!all[0].fits(JoinWay::RecoveryKit));

    for way in [JoinWay::Approval, JoinWay::EmailCode] {
        let signed = tell(&w.log, &d2, way, &d2);
        let told = verify_notice(&w.log, &signed).expect("approval");
        assert_eq!(told.way, way);
        assert!(told.by_itself);
    }
}

#[test]
fn a_computer_that_signed_out_is_still_told_of() {
    let mut w = email_account();
    let d2 = w.key("d2");
    let r2 = w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    w.sign_out(&d2, &r2, 130);
    assert!(!w.log.state().keys.contains_key(&d2.public_key()));

    // It was in the account when the entry was written, so its own notice
    // still holds; it is no longer in now.
    let told = verify_notice(&w.log, &signed).expect("still verifies");
    assert!(!told.still_in);
    assert!(told.by_itself);
    let told = verify_notice(&w.log, &tell(&w.log, &d2, JoinWay::EmailCode, &w.first))
        .expect("told by the first computer");
    assert!(!told.still_in);
    assert_eq!(joins(&w.log).len(), 1, "signing out is not a join");
}

#[test]
fn a_key_that_left_and_came_back_joined_twice() {
    let mut w = email_account();
    let d2 = w.key("d2");
    let r2 = w.join_by_email(&d2, 120);
    let first_time = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    w.sign_out(&d2, &r2, 130);
    w.join_by_approval(&d2, 140);

    let all = joins(&w.log);
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|j| j.computer == d2.public_key()));
    assert_eq!((all[0].seq, all[1].seq), (2, 4));
    assert_ne!(all[0].id(), all[1].id());

    // A notice made now is of the latest join.
    let again = Notice::of(&w.log, &d2.public_key(), JoinWay::Approval).expect("notice");
    assert_eq!((again.seq, again.entry), (4, w.entry(4)));
    assert_eq!(again.join_id(), all[1].id());
    let second_time = again.sign(&d2).expect("sign");
    assert_ne!(second_time.id(), first_time.id());

    // Both still verify; the computer is in the account again.
    let told = verify_notice(&w.log, &first_time).expect("first join");
    assert_eq!(told.join, all[0]);
    assert!(told.still_in);
    let told = verify_notice(&w.log, &second_time).expect("second join");
    assert_eq!(told.join, all[1]);

    // Each is news once.
    let mut shown = Shown::new();
    assert_eq!(shown.news(&w.log, &w.first.public_key()), all);
}

#[test]
fn a_join_told_twice_and_then_read_in_the_log_is_shown_once() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let own = w.first.public_key();
    let by_itself = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let by_other = tell(&w.log, &d2, JoinWay::Approval, &w.first);

    let mut shown = Shown::new();
    assert!(shown.is_empty());
    let told = verify_notice(&w.log, &by_itself).expect("verifies");
    assert!(shown.show(&told.join, &own), "shown the first time");
    let told = verify_notice(&w.log, &by_other).expect("verifies");
    assert!(
        !shown.show(&told.join, &own),
        "not again for another notice"
    );
    assert!(
        shown.news(&w.log, &own).is_empty(),
        "nor once read in the log"
    );
    assert_eq!(shown.len(), 1);
    assert!(shown.has(&told.join.id()));
}

#[test]
fn a_join_read_in_the_log_first_is_not_shown_again_by_a_notice() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let own = w.first.public_key();

    let mut shown = Shown::new();
    let news = shown.news(&w.log, &own);
    assert_eq!(news, joins(&w.log));
    assert!(shown.news(&w.log, &own).is_empty());
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let told = verify_notice(&w.log, &signed).expect("verifies");
    assert!(!shown.show(&told.join, &own));
    assert_eq!(shown.len(), 1);
}

#[test]
fn a_computer_is_never_shown_its_own_join() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let own = d2.public_key();

    let mut shown = Shown::new();
    let news = shown.news(&w.log, &own);
    assert_eq!(news.len(), 1);
    assert_eq!(news[0].computer, d3.public_key());
    let own_join = joins(&w.log)[0].clone();
    assert_eq!(own_join.computer, own);
    assert!(shown.has(&own_join.id()), "remembered all the same");
    assert_eq!(shown.len(), 2);

    // Its own notice, signed by itself, is not shown either.
    let mut fresh = Shown::new();
    let told =
        verify_notice(&w.log, &tell(&w.log, &d2, JoinWay::EmailCode, &d2)).expect("verifies");
    assert!(!fresh.show(&told.join, &own));
    assert!(fresh.has(&told.join.id()));
    assert!(!fresh.show(&told.join, &own));
}

#[test]
fn a_computer_caught_up_is_shown_only_later_joins() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    let own = d2.public_key();

    // d2 has just joined: what came before is not news to it.
    let mut shown = Shown::caught_up(&w.log);
    assert_eq!(shown.len(), 1);
    assert!(shown.news(&w.log, &own).is_empty());

    w.join_by_email(&d3, 130);
    let news = shown.news(&w.log, &own);
    assert_eq!(news.len(), 1);
    assert_eq!(news[0].computer, d3.public_key());
    assert!(shown.news(&w.log, &own).is_empty());

    assert!(Shown::caught_up(&email_account().log).is_empty());
}

#[test]
fn news_comes_oldest_first() {
    let mut w = email_account();
    let (d2, d3, d4) = (w.key("d2"), w.key("d3"), w.key("d4"));
    w.join_by_email(&d2, 120);
    w.join_by_kit(&d3, 130);
    w.join_by_approval(&d4, 140);

    let mut shown = Shown::new();
    let news = shown.news(&w.log, &w.first.public_key());
    let seqs: Vec<u64> = news.iter().map(|j| j.seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);
    let ats: Vec<u64> = news.iter().map(|j| j.at).collect();
    assert_eq!(ats, vec![120, 130, 140]);
    let who: Vec<PublicKey> = news.iter().map(|j| j.computer.clone()).collect();
    assert_eq!(who, vec![d2.public_key(), d3.public_key(), d4.public_key()]);
    let roles: Vec<Role> = news.iter().map(|j| j.signed_by).collect();
    assert_eq!(roles, vec![Role::Device, Role::Recovery, Role::Device]);
    assert_eq!(news, joins(&w.log));
}

#[test]
fn what_was_shown_is_kept_across_restarts() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let own = w.first.public_key();

    let mut shown = Shown::new();
    shown.news(&w.log, &own);
    let stored: Vec<JoinId> = shown.ids().collect();
    assert_eq!(stored.len(), 2);
    let restored: Shown = stored.into_iter().collect();
    assert_eq!(restored, shown);
    assert_eq!(restored.len(), 2);
    assert!(!restored.is_empty());
    for join in joins(&w.log) {
        assert!(restored.has(&join.id()));
    }
    let mut restored = restored;
    assert!(restored.news(&w.log, &own).is_empty());

    let unknown = JoinId {
        entry: Digest::from_bytes([1; 32]),
        key: Digest::from_bytes([2; 32]),
    };
    assert!(!restored.has(&unknown));
    assert_eq!(Shown::new(), Vec::<JoinId>::new().into_iter().collect());
}

#[test]
fn the_notice_payload_encoding_is_stable() {
    let notice = Notice {
        version: notice::VERSION,
        account: PrincipalId::from_genesis(&Digest::from_bytes([0x11; 32])),
        seq: 5,
        entry: Digest::from_bytes([0x22; 32]),
        computer: PublicKey::new(KeyAlg::Ed25519, vec![0x33; 32]).expect("key"),
        way: JoinWay::Approval,
    };
    let bytes = to_cbor(&notice).expect("encode");
    assert_eq!(id_core::hex(&bytes), PINNED);
    assert_eq!(
        id_core::from_cbor::<Notice>(&bytes).expect("decode"),
        notice
    );
    assert_eq!(to_cbor(&RawNotice::of(&notice)).expect("encode"), bytes);
    assert_eq!(notice::DOMAIN, "sign-in-notice");
    assert_eq!(notice::VERSION, 1);
}

/// A map of six fields: `v` 1; `acct` the 72-character ID; `seq` 5;
/// `entry` 32 bytes of 0x22; `key` with `a` "ed25519" and `k` 32 bytes of
/// 0x33; `way` 3 for an approval.
const PINNED: &str = concat!(
    "a6",
    "617601",
    "6461636374",
    "7848",
    "6469643a69736f3a",
    "3131313131313131313131313131313131313131313131313131313131313131",
    "3131313131313131313131313131313131313131313131313131313131313131",
    "63736571",
    "05",
    "65656e747279",
    "5820",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "636b6579",
    "a2",
    "6161",
    "6765643235353139",
    "616b",
    "5820",
    "3333333333333333333333333333333333333333333333333333333333333333",
    "63776179",
    "03",
);

#[test]
fn every_refusal_reads_differently() {
    let all = [
        NoticeError::Malformed,
        NoticeError::BadSignature,
        NoticeError::Signer("no key".into()),
        NoticeError::OtherAccount,
        NoticeError::AheadOfLog { have: 2, want: 3 },
        NoticeError::OtherEntry,
        NoticeError::NotAJoin,
        NoticeError::WrongWay,
        NoticeError::NotADevice,
    ];
    let texts: Vec<String> = all.iter().map(ToString::to_string).collect();
    for (i, text) in texts.iter().enumerate() {
        assert!(!text.is_empty());
        for other in &texts[i + 1..] {
            assert_ne!(text, other);
        }
    }
    assert!(texts[4].contains('2') && texts[4].contains('3'));
    assert!(texts[2].contains("no key"));
}

/// A join as a plain value, to check the fields the tests above rely on.
#[test]
fn a_join_is_named_by_its_entry_and_key() {
    let computer = PublicKey::new(KeyAlg::Ed25519, vec![9; 32]).expect("key");
    let join = Join {
        computer: computer.clone(),
        seq: 3,
        entry: Digest::from_bytes([4; 32]),
        at: 50,
        signed_by: Role::Device,
    };
    let other_time = Join {
        seq: 7,
        at: 90,
        ..join.clone()
    };
    assert_eq!(
        join.id(),
        other_time.id(),
        "seq and time are not part of it"
    );
    assert_eq!(join.id().key, computer.fingerprint());
}
