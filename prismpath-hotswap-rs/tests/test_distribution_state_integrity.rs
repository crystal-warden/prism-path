// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! State integrity of the Rust host PEP (spec-policy-distribution.md section 21.8, rules SI1 to SI9): the signed
//! witness binding the install state to the node (SI2, SI3), the write order (SI4), the sequence floor a lost record
//! does not lower (SI5), owner-only file modes and exposed stores (SI6), what a frozen or locked PEP reports in
//! beats and status (SI7), the owed install event (SI8) and the failed counter write (SI9). Each test names the
//! conformance case of section 20 it covers.

#[path = "common/mod.rs"]
mod common;
#[path = "common/dist.rs"]
mod dist;
#[path = "common/install.rs"]
mod installs;

use dist::*;
use installs::*;
use prismpath_hotswap_rs::host_io;
use prismpath_hotswap_rs::dist::install::{self, SetKind};
use prismpath_hotswap_rs::host_adapter::HostAdapter;
use prismpath_hotswap_rs::dist::pep::{Pep, REFUSE};
use prismpath_hotswap_rs::dist::state_record::StateRecord;
use prismpath_hotswap_rs::dist::{ArtifactKind, Hex64};
use serde_json::{json, Value};
use std::path::Path;

fn events(enforcement_point: &mut Installer) -> Vec<(&'static str, Option<String>)> {
    enforcement_point
        .pep
        .drain()
        .into_iter()
        .map(|raw| {
            let record = enforcement_point.read(&raw);
            (record.event, record.cause)
        })
        .collect()
}

fn provision(enforcement_point: &mut Installer, anchor: &[u8]) -> Result<StateRecord, String> {
    let fingerprint = enforcement_point.pep.provision(anchor).map_err(|error| error.to_string())?;
    let signed = enforcement_point.pep.confirm(&fingerprint).map_err(|error| error.to_string())?;
    Ok(enforcement_point.read(&signed))
}

fn stage_release(enforcement_point: &mut Installer, body: &[u8], number: i64) -> StateRecord {
    let sealed = ppt(body, &at(number));
    if let Some((statement_sealed, statement)) = covering_statement(&sealed) {
        let _ = enforcement_point.pep.stage(&statement_sealed, &statement);
    }
    let signed = enforcement_point.pep.stage(&sealed, body).unwrap();
    enforcement_point.read(&signed)
}

fn open_built_with(enforcement_point: &Installer, qualification: Value) -> Pep<HostAdapter> {
    let dir = enforcement_point.state_dir();
    let host = prismpath_hotswap_rs::host::PolicyHost::new(dir.to_str().unwrap(), Vec::new(), qualification, Vec::new()).unwrap();
    let adapter = if enforcement_point.layout { HostAdapter::with_layout(host, layout()) } else { HostAdapter::new(host) };
    Pep::with_install_copy(
        dir.to_str().unwrap(),
        adapter,
        enforcement_point.key.clone(),
        clock_of(&enforcement_point.now),
        REFUSE,
        true,
        enforcement_point.copy.as_deref().map(|path| path.to_str().unwrap()),
    )
    .unwrap()
}

fn copy_dir_all(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    std::fs::set_permissions(dst, std::fs::metadata(src).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
            std::fs::set_permissions(&target, entry.metadata().unwrap().permissions()).unwrap();
        }
    }
}

fn remove_any(path: &Path) {
    if path.is_dir() {
        std::fs::remove_dir_all(path).unwrap();
    } else if path.exists() {
        std::fs::remove_file(path).unwrap();
    }
}

fn list_set(enforcement_point: &Installer, number: i64, tables: &[&[u8]], widens: bool, replaces: Option<Option<Hex64>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let replaces = match replaces {
        Some(explicit) => explicit,
        None => enforcement_point.held(CEILING),
    };
    ceiling_set(tables, &SetArgs { seq: number, widens, replaces, ..SetArgs::default() })
}

/// case_326: SI3, IS10, P1. A host PEP holding a ceiling and a release loses both copies of its install record and
/// its marks file. It starts `dist:install-lost` and frozen, and a release outside the old ceiling never commits.
#[test]
fn case_326_a_pep_whose_record_and_marks_are_removed_is_frozen_not_new() {
    let mut enforcement_point = Installer::plain("si_326", 2);
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    let dist = enforcement_point.dist();
    remove_any(&dist.join("install/record.json"));
    remove_any(&dist.join("install-copy/record.json"));
    remove_any(&dist.join("marks.json"));
    enforcement_point.reopen();
    assert!(events(&mut enforcement_point).contains(&("refused", Some("dist:install-lost".to_string()))));
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 2).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.pep.active().unwrap().bodies[&ArtifactKind::PolicyPpt], image(5));
}

/// case_327: SI3, IS10, P4, SI7. A ceiling lost by a domain change is known only by its mark. Removing the marks
/// file after the provisioning, and before it, leaves the ceiling lost, reported at start with subject
/// `install.ceiling`, and a release outside it is `dist:install-lost`.
#[test]
fn case_327_a_removed_marks_file_keeps_a_ceiling_lost_by_a_domain_change_lost() {
    for when in ["after", "before"] {
        let mut enforcement_point = Installer::plain(&format!("si_327_{when}"), 2);
        assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
        assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
        let mut other = qualification();
        other["fields"]["other"] = json!("int");
        let other_domain = install::domain_sha256(Some(&other));
        enforcement_point.pep = open_built_with(&enforcement_point, other.clone());
        if when == "before" {
            remove_any(&enforcement_point.dist().join("marks.json"));
        }
        provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, other_domain)))).unwrap();
        if when == "after" {
            remove_any(&enforcement_point.dist().join("marks.json"));
        }
        enforcement_point.pep = open_built_with(&enforcement_point, other);
        assert!(enforcement_point.pep.installed.ceiling_lost);
        let start_records: Vec<StateRecord> = enforcement_point.pep.drain().into_iter().map(|raw| enforcement_point.read(&raw)).collect();
        assert!(
            start_records
                .iter()
                .any(|record| record.event == "refused" && record.cause.as_deref() == Some("dist:install-lost") && Installer::entry(record).subject == "install.ceiling"),
            "SI7: a ceiling lost only by its mark is refused at start with subject install.ceiling"
        );
        assert_eq!(stage_release(&mut enforcement_point, &image(8), 2).cause.as_deref(), Some("dist:install-lost"));
    }
}

/// case_328: SI1, SI3. The install part copied while a wider ceiling was held, put back after a narrower ceiling
/// was applied, is not the record the witness names: `dist:install-lost` and frozen, so the release outside the
/// ceiling never commits. The whole state copied with its witness on every medium is taken, the limit SI1 names.
#[test]
fn case_328_an_older_install_part_is_found_and_a_whole_older_copy_is_the_named_limit() {
    let mut enforcement_point = Installer::plain("si_328", 2);
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 1, &[&image(5), &image(6), &image(8)], false, None)).event, "install-applied");
    let dist = enforcement_point.dist();
    let older = enforcement_point.scratch.join("older/dist");
    copy_dir_all(&dist, &older);
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 2, &[&image(5), &image(6)], false, None)).event, "install-applied");
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:above-ceiling"));
    for name in ["install", "install-copy"] {
        remove_any(&dist.join(name));
        copy_dir_all(&older.join(name), &dist.join(name));
    }
    std::fs::copy(older.join("marks.json"), dist.join("marks.json")).unwrap();
    enforcement_point.reopen();
    assert!(events(&mut enforcement_point).contains(&("refused", Some("dist:install-lost".to_string()))));
    assert!(enforcement_point.pep.installed.record_lost);
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:install-lost"));

    remove_any(&dist);
    copy_dir_all(&older, &dist); // the whole older state, the witness with it
    enforcement_point.reopen();
    assert!(!enforcement_point.pep.installed.record_lost && !enforcement_point.pep.installed.ceiling_lost && enforcement_point.seq_of(CEILING) == 1);
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).event, "staged");
}

/// case_329: SI2, SI3. Node X starts over node Y's install part, and over Y's whole state. Y's record is not the
/// one X's witness names and Y's witness names another node, so X is `dist:install-lost`, frozen, every mark set.
#[test]
fn case_329_another_nodes_state_is_not_taken() {
    for part in ["install", "whole"] {
        let mut x = Installer::plain(&format!("si_329_x_{part}"), 2);
        let y_scratch = common::Scratch::new(&format!("si_329_y_{part}"));
        let y_now = std::rc::Rc::new(std::cell::Cell::new(NOW));
        let y_key = test_key("Y");
        let mut y_pep = open_built(&y_scratch.join("host"), &y_now, &y_key, None, false).unwrap();
        let fp = y_pep.provision(&anchor2(&INSTALL_KEYS, 2, &[], 0)).unwrap();
        y_pep.confirm(&fp).unwrap();
        y_pep.drain();
        let mut y = Installer { scratch: y_scratch, now: y_now, key: y_key, copy: None, pep: y_pep, layout: false };

        assert_eq!(x.send(&list_set(&x, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
        assert_eq!(y.send(&list_set(&y, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
        assert_eq!(y.send(&list_set(&y, 2, &[&image(5), &image(6), &image(8)], true, None)).event, "install-widened");

        if part == "install" {
            for name in ["install", "install-copy"] {
                let target = x.dist().join(name);
                remove_any(&target);
                copy_dir_all(&y.dist().join(name), &target);
            }
        } else {
            let target = x.dist();
            remove_any(&target);
            copy_dir_all(&y.dist(), &target);
        }
        x.reopen();
        assert!(events(&mut x).contains(&("refused", Some("dist:install-lost".to_string()))));
        assert!(x.pep.installed.record_lost);
        assert!(x.pep.installed.marks.ceiling && x.pep.installed.marks.install);
        if part == "whole" {
            assert!(x.pep.install_status().witness_lost);
        }
        assert_eq!(stage_release(&mut x, &image(8), 1).cause.as_deref(), Some("dist:install-lost"));
    }
}

/// case_330: SI5, IS6, IS10, IS12 (N2). A host PEP holds a ceiling at seq 2 that replaced a wider one at seq 1, and
/// a fallback policy at seq 3. Both copies of its record are lost and it is provisioned with the same install keys.
/// Each install sequence starts at the witness's floor, so the old ceilings are `dist:seq-replay`, the ceiling stays
/// lost and a release outside it is `dist:install-lost`, and a new ceiling at seq 3 stands out.
#[test]
fn case_330_a_provisioning_over_a_lost_record_starts_at_the_sequence_floor() {
    let mut enforcement_point = Installer::plain("si_330", 2);
    let wide = list_set(&enforcement_point, 1, &[&image(5), &image(6), &image(8)], false, None);
    assert_eq!(enforcement_point.send(&wide).event, "install-applied");
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 2, &[&image(5), &image(6)], false, None)).event, "install-applied");
    assert_eq!(enforcement_point.send(&fallback_set(&image(5), &SetArgs { seq: 3, widens: true, ..SetArgs::default() })).event, "install-widened");
    for path in ["install/record.json", "install-copy/record.json"] {
        std::fs::write(enforcement_point.dist().join(path), b"gone").unwrap();
    }
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.record_lost);
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0)).unwrap();
    let record = enforcement_point.pep.installed.record.as_ref().unwrap();
    assert_eq!(record.seqs, [0, 3, 2]);
    assert!(enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(enforcement_point.send(&wide).cause.as_deref(), Some("dist:seq-replay"));
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 2, &[&image(5), &image(6)], false, Some(None))).cause.as_deref(), Some("dist:seq-replay"));
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 3, &[&image(5), &image(6)], true, Some(None))).event, "install-widened");
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:above-ceiling"));
}

/// case_330: SI5. Over a lost record (and over a wiped `dist/` with a second-medium witness, SI3 item 4), an anchor
/// whose install trust sequence is below the witness's floor is `dist:trust-replay`.
#[test]
fn case_330_a_trust_sequence_below_the_floor_is_refused_over_a_lost_record() {
    let mut enforcement_point = Installer::plain_with("si_330_trust", &anchor2(&INSTALL_KEYS, 2, &[], 2), &[], true);
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
    std::fs::write(enforcement_point.dist().join("install/record.json"), b"gone").unwrap();
    std::fs::write(enforcement_point.copy.as_ref().unwrap().join("record.json"), b"gone").unwrap();
    enforcement_point.reopen();
    let err = enforcement_point.pep.provision(&anchor2(&INSTALL_KEYS, 2, &[], 1)).unwrap_err().to_string();
    assert!(err.contains("dist:trust-replay"), "unexpected error: {err}");

    // SI3 item 4, SI5: removing whole dist/ leaves the second medium's witness whose floors and marks carry over
    remove_any(&enforcement_point.dist());
    enforcement_point.reopen();
    assert!(!enforcement_point.pep.is_provisioned());
    let err = enforcement_point.pep.provision(&anchor2(&INSTALL_KEYS, 2, &[], 1)).unwrap_err().to_string();
    assert!(err.contains("dist:trust-replay"), "unexpected error over wiped dist: {err}");
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 2)).unwrap();
    assert_eq!(enforcement_point.seq_of(CEILING), 1);
    assert!(enforcement_point.pep.installed.ceiling_lost);
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
fn assert_private_tree(root: &Path) {
    assert_eq!(mode_of(root), 0o700, "{}", root.display());
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            assert_private_tree(&path);
        } else {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != "audit.log" && !name.ends_with(".tmp") {
                assert_eq!(mode_of(&path), 0o600, "{}", path.display());
            }
        }
    }
}

/// case_331: SI6, Q5. A new PEP's directories are 0700 and its files 0600. A start over a `dist/` the group can
/// write, and over a second medium others can write, is locked with `dist:floor-lost` and its install record lost,
/// and a provisioning sets the modes again and unlocks it.
#[cfg(unix)]
#[test]
fn case_331_the_state_is_owner_only_and_an_exposed_one_locks() {
    use std::os::unix::fs::PermissionsExt;
    let mut enforcement_point = Installer::plain_with("si_331", &anchor2(&INSTALL_KEYS, 2, &[], 0), &[], true);
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 1, &[&image(5), &image(9)], false, None)).event, "install-applied"); // IS3: its ceiling
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    let copy = enforcement_point.copy.clone().unwrap();
    assert_private_tree(&enforcement_point.dist());
    assert_private_tree(&copy);

    for (exposed, bad_mode) in [(enforcement_point.dist(), 0o770), (copy.clone(), 0o702)] {
        std::fs::set_permissions(&exposed, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        enforcement_point.reopen();
        let got = events(&mut enforcement_point);
        assert!(got.contains(&("refused", Some("dist:install-lost".to_string()))));
        assert_eq!(enforcement_point.pep.state(), "locked");
        assert!(enforcement_point.pep.installed.record_lost);
        assert_eq!(enforcement_point.pep.install_status().exposed, vec![exposed.to_str().unwrap().to_string()]);
        let beat = enforcement_point.pep.record("beat", None).unwrap();
        assert_eq!(enforcement_point.read(&beat).cause.as_deref(), Some("dist:floor-lost"));
        provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0)).unwrap();
        assert_eq!(mode_of(&exposed), 0o700);
        assert_ne!(enforcement_point.pep.state(), "locked");
        assert!(enforcement_point.pep.install_status().exposed.is_empty());
        enforcement_point.reopen();
        assert_ne!(enforcement_point.pep.state(), "locked");
        assert!(!enforcement_point.pep.installed.record_lost);
    }
}

/// case_332: SI7, H1, H10. A PEP whose ceiling is lost beats with `dist:install-lost` and subject 3, one whose
/// record is lost with subject 0, one that is locked with `dist:floor-lost`, each beat as long as a plain one.
/// Status says frozen with the lost kinds.
#[test]
fn case_332_a_frozen_or_locked_pep_says_so_in_every_beat_and_in_status() {
    let mut plain = Installer::plain("si_332_plain", 2);
    assert_eq!(plain.send(&list_set(&plain, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
    let normal = plain.pep.record("beat", None).unwrap();
    assert_eq!(plain.read(&normal).cause, None);
    let plain_status = plain.pep.install_status();
    assert!(!plain_status.frozen && plain_status.lost.is_empty() && plain_status.install_id.is_some());

    let mut ceiling = Installer::plain("si_332_ceiling", 2);
    assert_eq!(ceiling.send(&list_set(&ceiling, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
    for name in ["install", "install-copy"] {
        for entry in std::fs::read_dir(ceiling.dist().join(name).join("blobs")).unwrap() {
            std::fs::write(entry.unwrap().path(), b"gone").unwrap();
        }
    }
    ceiling.reopen();
    let beat = ceiling.pep.record("beat", None).unwrap();
    let read = ceiling.read(&beat);
    assert_eq!((read.event, read.cause.as_deref(), Installer::entry(&read).subject), ("beat", Some("dist:install-lost"), "install.ceiling"));
    assert_eq!(beat.len(), normal.len());
    let status = ceiling.pep.install_status();
    assert!(status.frozen && status.ceiling_lost && !status.record_lost && status.lost == vec![SetKind::Ceiling]);

    let mut lost = Installer::plain("si_332_lost", 2);
    assert_eq!(lost.send(&list_set(&lost, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
    for path in ["install/record.json", "install-copy/record.json"] {
        std::fs::write(lost.dist().join(path), b"gone").unwrap();
    }
    lost.reopen();
    let beat = lost.pep.record("beat", None).unwrap();
    let read = lost.read(&beat);
    assert_eq!((read.event, read.cause.as_deref(), Installer::entry(&read).subject), ("beat", Some("dist:install-lost"), "none"));
    assert_eq!(beat.len(), normal.len());
    let status = lost.pep.install_status();
    assert!(status.frozen && status.record_lost && status.install_id.is_none());

    let mut locked = Installer::plain("si_332_locked", 2);
    assert_eq!(locked.send(&list_set(&locked, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
    std::fs::write(locked.dist().join("floor.json"), b"gone").unwrap();
    locked.reopen();
    let beat = locked.pep.record("beat", None).unwrap();
    assert_eq!(locked.read(&beat).cause.as_deref(), Some("dist:floor-lost"));
    assert_eq!(beat.len(), normal.len());
}

/// case_333: SI8, SF4, IS12. The apply of a fallback policy that widens, or of the empty set of the fallback policy
/// after one, fails at the write after its record. The set is in force, and the resend of its statement, or the next
/// start, makes `install-widened` or `install-applied` once, never a beat for it. The PEP holds a ceiling first that
/// lists the fallback policy (IS3).
#[test]
fn case_333_a_set_in_force_after_a_late_failed_write_makes_its_event() {
    for (applied, then) in [("widening", "resend"), ("widening", "restart"), ("empty", "resend"), ("empty", "restart")] {
        let mut enforcement_point = Installer::plain(&format!("si_333_{applied}_{then}"), 2);
        enforcement_point.send(&ceiling_set(&[&image(9)], &SetArgs { widens: false, ..seq(1) }));
        let mut pairs = fallback_set(&image(9), &seq(1));
        let (mut event, mut cause) = ("install-widened", Some("dist:install-widened"));
        if applied == "empty" {
            assert_eq!(enforcement_point.send(&pairs).event, "install-widened");
            pairs = empty_set(FALLBACK, &SetArgs { seq: 2, widens: false, replaces: Some(h(&image(9))), ..SetArgs::default() });
            (event, cause) = ("install-applied", None);
        }
        // the first write of install/staged.json stages the statement, the second drops it after the record is durable
        host_io::fault::fail_write("install/staged.json", 2);
        let failed = pairs.iter().map(|(sealed, body)| enforcement_point.pep.stage(sealed, body)).any(|res| res.is_err());
        assert!(failed, "{applied} {then}");
        assert_eq!(enforcement_point.held(FALLBACK).is_some(), applied == "widening", "{applied} {then}");
        assert_eq!(enforcement_point.seq_of(FALLBACK), if applied == "widening" { 1 } else { 2 }, "{applied} {then}");
        enforcement_point.pep.drain();
        if then == "restart" {
            enforcement_point.reopen();
            let got: Vec<StateRecord> = enforcement_point.pep.drain().into_iter().map(|raw| enforcement_point.read(&raw)).collect();
            let made = got.iter().filter(|record| record.event == event).collect::<Vec<_>>();
            assert_eq!(made.len(), 1, "{applied} restart should report the owed {event}");
            assert_eq!((made[0].cause.as_deref(), Installer::entry(made[0]).subject), (cause, "install.fallback"));
        } else {
            let resent = enforcement_point.send(&pairs[pairs.len() - 1..]);
            assert_eq!((resent.event, resent.cause.as_deref()), (event, cause), "{applied}");
            assert_eq!(Installer::entry(&resent).subject, "install.fallback");
        }
        assert_eq!(enforcement_point.send(&pairs[pairs.len() - 1..]).event, "beat");
        enforcement_point.reopen();
        assert!(events(&mut enforcement_point).iter().all(|(one, _)| *one != event), "{applied} {then}");
    }
}

/// case_335: SI9, H3. The counter write of a record fails: no record is sent. After a restart every counter sent is
/// above every counter sent before.
#[test]
fn case_335_a_record_whose_counter_write_fails_is_not_sent() {
    let mut enforcement_point = Installer::plain("si_335", 2);
    let mut sent: Vec<u64> = enforcement_point.pep.drain().into_iter().map(|raw| enforcement_point.read(&raw).counter).collect();
    let beat = enforcement_point.pep.record("beat", None).unwrap();
    sent.push(enforcement_point.read(&beat).counter);
    enforcement_point.pep.drain();

    host_io::fault::fail_write("counter.json", 1);
    assert!(enforcement_point.pep.record("beat", None).is_err());
    assert!(enforcement_point.pep.drain().is_empty());

    enforcement_point.reopen();
    let mut later: Vec<u64> = enforcement_point.pep.drain().into_iter().map(|raw| enforcement_point.read(&raw).counter).collect();
    let beat = enforcement_point.pep.record("beat", None).unwrap();
    later.push(enforcement_point.read(&beat).counter);
    assert!(*later.iter().min().unwrap() > *sent.iter().max().unwrap());
}

/// SI2, SI3: a witness with a forged signature or altered field does not count and triggers `witness_lost`.
#[test]
fn witness_signature_verifies_and_forgery_freezes() {
    let mut enforcement_point = Installer::plain("si_witness_sig", 2);
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 1, &[&image(5), &image(6)], false, None)).event, "install-applied");
    let raw = std::fs::read(enforcement_point.dist().join("witness.json")).unwrap();
    let parsed = install::Witness::read(&raw, Some(&enforcement_point.pep.instance_public())).expect("valid witness");
    assert_eq!(parsed.floors.set(SetKind::Ceiling), 1);
    assert!(install::Witness::read(&raw, Some(&public("Y"))).is_none());
    // Tamper with gen in both witness copies
    let text = String::from_utf8(raw).unwrap();
    let tampered = text.replace(&format!("\"gen\":{}", parsed.gen), &format!("\"gen\":{}", parsed.gen + 1));
    assert_ne!(tampered, text);
    for path in enforcement_point.pep.installed.witness_paths() {
        std::fs::write(path, tampered.as_bytes()).unwrap();
    }
    enforcement_point.reopen();
    assert!(enforcement_point.pep.install_status().witness_lost);
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.pep.installed.ceiling_lost);
    assert!(events(&mut enforcement_point).contains(&("refused", Some("dist:install-lost".to_string()))));
}

/// case_336: SI10, the Rust half. A stream home's run attests its image with the sealed `policy.core` envelope of
/// the committed release. Its signatures count at the threshold of the anchor's authority keys and its body is the
/// run's image, and the same envelope signed by another key does not count. These are the checks the core evidence
/// example makes of such a run (`check_release_image`), on the attestation the Python home wrote
/// (tests/fixtures/stream_run.json). `test_distribution_parity.py` runs the example itself on a fresh run.
#[test]
fn case_336_a_stream_homes_release_attestation_counts_under_the_anchor_alone() {
    use prismpath_hotswap_rs::dist::{envelope, trust, ArtifactKind, AUTHORITY};
    let raw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/stream_run.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let field = |name: &str| hex::decode(doc[name].as_str().unwrap()).unwrap();
    let (anchor, image) = (field("anchor"), field("image"));
    let store = trust::read_anchor(&anchor).unwrap().store();
    let counts = |sealed: &[u8]| {
        let (bytes, entries) = envelope::unseal(sealed).unwrap();
        let read = envelope::read(bytes).unwrap();
        assert_eq!(read.artifact, ArtifactKind::PolicyCore);
        assert_eq!(read.body_sha256.to_string(), prismpath_hotswap_rs::sha256_hex(&image));
        store.counting(&entries, &envelope::signed_message(bytes), AUTHORITY).cause.is_none()
    };
    assert!(counts(&field("sealed")), "the committed release counts under the anchor's keys");
    assert!(!counts(&field("forged")), "the same envelope signed by another key does not");
}

/// case_342: SI10, RC4, the Rust half. A floor answered run of a stream home attests its image with the action
/// floor's `install.floor` statement. Its signatures count at the install threshold of the install keys the anchor
/// pins and its `policy.core` body is the run's image, and the same statement signed by the authority key, or by
/// another key, does not count. These are the checks the core evidence example makes of such a run, on the
/// attestation the Python home wrote (tests/fixtures/stream_floor_run.json).
#[test]
fn case_342_a_floor_answered_runs_attestation_counts_under_the_anchors_install_keys_alone() {
    use prismpath_hotswap_rs::dist::{envelope, install, trust, ArtifactKind};
    let raw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/stream_floor_run.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let field = |name: &str| hex::decode(doc[name].as_str().unwrap()).unwrap();
    let (anchor, image) = (field("anchor"), field("image"));
    let part = trust::read_anchor(&anchor).unwrap().install.expect("the anchor pins install keys");
    let counts = |sealed: &[u8]| {
        let (bytes, entries) = envelope::unseal(sealed).unwrap();
        let read = envelope::read(bytes).unwrap();
        assert_eq!(read.artifact, ArtifactKind::InstallFloor);
        assert!(install::install_meta(&read).is_some_and(|meta| meta.as_name == install::AsName::Artifact(ArtifactKind::PolicyCore)));
        assert_eq!(read.body_sha256.to_string(), prismpath_hotswap_rs::sha256_hex(&image));
        part.counting(&entries, &envelope::signed_message(bytes)).cause.is_none()
    };
    assert!(counts(&field("sealed")), "the floor's install statement counts under the anchor's install keys");
    assert!(!counts(&field("by_authority")), "signed by the authority key it does not");
    assert!(!counts(&field("by_other")), "signed by another key it does not");
}

/// case_343: P4, CL4, SI5, IS10. An anchor with no install part is refused while the install record is lost or the
/// ceiling is lost, whether or not any set is held. A release outside the ceiling stays `dist:install-lost` before and
/// after a restart. A healthy PEP that holds a ceiling, and then another that replaced it at a higher seq, takes the
/// anchor as on main.
#[test]
fn case_343_an_anchor_with_no_install_part_never_clears_a_lost_record_or_ceiling() {
    let bare = anchor2_checked(&["A"], "C", None);

    // 1. Held ceiling + lose both record copies + restart -> bare anchor refused, release outside ceiling refused.
    let mut enforcement_point = Installer::plain("si_nopart_lost_ceil", 2);
    assert_eq!(enforcement_point.send(&list_set(&enforcement_point, 1, &[&image(5), &image(7)], false, None)).event, "install-applied");
    remove_any(&enforcement_point.dist().join("install/record.json"));
    remove_any(&enforcement_point.dist().join("install-copy/record.json"));
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.pep.installed.ceiling_lost);
    assert!(provision(&mut enforcement_point, &bare).unwrap_err().contains("target-mismatch"));
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(stage_release(&mut enforcement_point, &image(6), 1).cause.as_deref(), Some("dist:install-lost"));
    enforcement_point.reopen();
    assert_eq!(stage_release(&mut enforcement_point, &image(6), 1).cause.as_deref(), Some("dist:install-lost"));

    // 2. Lost record with no ceiling ever held -> bare anchor still refused while record is lost.
    let mut no_ceil = Installer::plain("si_nopart_lost_no_ceil", 2);
    remove_any(&no_ceil.dist().join("install/record.json"));
    remove_any(&no_ceil.dist().join("install-copy/record.json"));
    no_ceil.reopen();
    assert!(no_ceil.pep.installed.record_lost && !no_ceil.pep.installed.ceiling_lost);
    assert!(provision(&mut no_ceil, &bare).unwrap_err().contains("target-mismatch"));

    // 3. Wiped dist/ with a second medium witness holding a ceiling (SI3.4: the record is not lost, the ceiling is).
    let mut wiped = Installer::plain_with("si_nopart_wiped", &anchor2(&INSTALL_KEYS, 2, &[], 0), &[], true);
    assert_eq!(wiped.send(&list_set(&wiped, 1, &[&image(5), &image(7)], false, None)).event, "install-applied");
    remove_any(&wiped.dist());
    wiped.reopen();
    assert!(wiped.pep.installed.record.is_none() && !wiped.pep.installed.record_lost && wiped.pep.installed.ceiling_lost);
    assert!(provision(&mut wiped, &bare).unwrap_err().contains("target-mismatch"));

    // 4. An intact record holding a ceiling, then one whose ceiling was replaced at a higher seq: the anchor is taken (P4).
    let mut intact = Installer::plain("si_nopart_intact", 2);
    assert_eq!(intact.send(&list_set(&intact, 1, &[&image(5), &image(7)], false, None)).event, "install-applied");
    assert_eq!(provision(&mut intact, &bare).unwrap().event, "provisioned");
    assert!(intact.held(CEILING).is_some() && !intact.pep.installed.ceiling_lost);
    assert_eq!(intact.send(&list_set(&intact, 2, &[&image(5)], false, None)).event, "install-applied");
    assert_eq!(intact.pep.installed.floors().set(SetKind::Ceiling), 2);
    assert_eq!(provision(&mut intact, &bare).unwrap().event, "provisioned");

    // 5. Control: fresh PEP with no ceiling and intact record still accepts a bare anchor (P4).
    let mut fresh = Installer::plain("si_nopart_fresh", 2);
    assert_eq!(provision(&mut fresh, &bare).unwrap().event, "provisioned");
}

/// Every copy of the rate book under `dir`, found by name so the test needs no copy path of its own.
fn rate_book_copies(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(rate_book_copies(&path));
        } else if path.file_name().is_some_and(|name| name == "rates.json") {
            found.push(path);
        }
    }
    found
}

/// The floor's override is allowed while the rate has room, and the release decides once it is spent.
fn floor_allows_override(enforcement_point: &mut Installer) -> bool {
    let decision = enforcement_point.pep.decide_request(Some(&request([3, 4, 1, 0])), || "release").unwrap();
    match decision.basis {
        Some("floor") => true,
        _ => {
            assert_eq!(decision.floor_unable.expect("a spent rate says so").reason, "rate_spent");
            false
        }
    }
}

/// case_377: SI11, AF8. The floor's rate of one override in 600 seconds is spent. With every copy of the rate counts
/// removed, and then damaged, the call after each is not allowed by the floor again.
#[test]
fn case_377_lost_rate_counts_of_a_host_floor_start_spent() {
    let mut enforcement_point = Installer::new("lost_rates", 2);
    enforcement_point.send(&ceiling_set(&[&good_table(), &image(5)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&floor_set(&good_table(), &SetArgs { rate: Some((1, 600)), ..seq(1) }));
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    let copies = rate_book_copies(&enforcement_point.dist());
    assert!(!copies.is_empty(), "applying a rated floor writes the first book (SI11)");
    assert!(floor_allows_override(&mut enforcement_point), "the first override is within the rate");
    assert!(!floor_allows_override(&mut enforcement_point), "the second is past it");
    for how in ["removed", "damaged"] {
        for path in &copies {
            if how == "removed" {
                std::fs::remove_file(path).unwrap();
            } else {
                std::fs::write(path, b"not a rate book").unwrap();
            }
        }
        assert!(!floor_allows_override(&mut enforcement_point), "a book {how} gives back no allow");
    }
}

/// case_377: SI11, AF8. One format name, one shape. The members `answers` and `open` beside `rules` read, and the
/// override Python counted is counted in Rust.
#[test]
fn case_377_a_book_a_python_enforcement_point_wrote_is_read_as_python_reads_it() {
    use prismpath_hotswap_rs::dist::rate_book::Book;
    let mut enforcement_point = Installer::new("python_shape_rates", 2);
    enforcement_point.send(&ceiling_set(&[&good_table(), &image(5)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&floor_set(&good_table(), &SetArgs { rate: Some((1, 600)), ..seq(1) }));
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    let copies = rate_book_copies(&enforcement_point.dist());
    // the book as Python writes it with one override spent in a window of this PEP's time
    let start = enforcement_point.now.get();
    let book = json!({"answers": [0, 0], "encoding": "canon/2", "format": "prismpath.dist-rates/1", "open": [],
                      "rules": {"policy.ppt:0": [start, 1]}});
    let raw = prismpath_rs::canon2::write_json(&book).unwrap();
    for path in &copies {
        std::fs::write(path, &raw).unwrap();
    }
    assert!(!floor_allows_override(&mut enforcement_point), "the override Python counted is counted in Rust");
    let loaded = Book::load([copies[0].display().to_string(), copies[copies.len() - 1].display().to_string()]);
    assert!(!loaded.is_lost());
    assert_eq!(loaded.counted("policy.ppt:0"), Some((start, 1)));
}
