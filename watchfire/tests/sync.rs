//! Keeping in step with Certigniter: the first copy, the feed, every check
//! a page passes before anything is stored, the guard on removals, and
//! repair from an export.

mod support;

use app::models::{ArchivedRecord, ExportKey, HeldRemoval, StoredRecord, Sync, SyncState};
use app::sync::{self, Failure, Options};
use laravel::db;
use laravel::testing::prelude::*;
use support::{Certigniter, app};
use verification_export::{Error as Untrusted, Signer, sign};

async fn served() -> laravel::Result<Vec<(String, i64, Option<String>)>> {
    let mut records: Vec<_> = StoredRecord::query()
        .filter(StoredRecord::kind.eq("certificate"))
        .get()
        .await?
        .into_iter()
        .map(|record| (record.subject, record.version, record.status))
        .collect();
    records.sort();
    Ok(records)
}

fn subjects(served: &[(String, i64, Option<String>)]) -> Vec<&str> {
    served.iter().map(|(subject, ..)| subject.as_str()).collect()
}

async fn follow(options: Options) -> app::sync::Outcome {
    sync::run(options).await.expect("the sync works")
}

#[laravel::test(app = app)]
async fn the_first_sync_takes_an_export_and_follows_the_feed(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter
        .issue("c1", "Wanjiru Kamau")
        .issue("c2", "Otieno Odhiambo")
        .revoke("c2");
    let http = certigniter.serve();

    let outcome = follow(Options::default()).await;

    assert_eq!(outcome.mode, "export");
    assert_eq!(
        served().await?,
        [
            ("c1".to_owned(), 1, Some("issued".to_owned())),
            ("c2".to_owned(), 2, Some("revoked".to_owned()))
        ]
    );
    let state = SyncState::current().await?.unwrap();
    assert_eq!((state.cursor, state.count), (3, 2));
    assert_eq!(ExportKey::query().count().await?, 1);
    http.assert_sent(|request| request.url().contains("/api/v1/backups/backup-1/position"));
    Ok(())
}

#[laravel::test(app = app)]
async fn an_export_in_many_parts_is_one_copy(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.part_size(2);
    for id in ["c1", "c2", "c3", "c4", "c5"] {
        certigniter.issue(id, id);
    }
    certigniter.document("/.well-known/did.json", "application/did+json", "{}");
    let _http = certigniter.serve();

    follow(Options::default()).await;

    assert_eq!(served().await?.len(), 5);
    assert_eq!(
        StoredRecord::query()
            .filter(StoredRecord::kind.eq("document"))
            .count()
            .await?,
        1
    );
    Ok(())
}

#[laravel::test(app = app)]
async fn later_changes_arrive_by_the_feed_and_versions_only_go_up(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau").issue("c2", "Otieno Odhiambo");
    let _http = certigniter.serve();
    follow(Options::default()).await;

    certigniter
        .issue("c3", "Achieng Ouma")
        .revoke("c1")
        .document(
            "/.well-known/did.json",
            "application/did+json",
            "{\"id\":\"did:web:acme.test\"}",
        )
        .organization("Acme Academy");
    let outcome = follow(Options::default()).await;
    assert_eq!((outcome.mode, outcome.entries), ("feed", 4));

    let served = served().await?;
    assert_eq!(subjects(&served), ["c1", "c2", "c3"]);
    assert_eq!(served[0].2.as_deref(), Some("revoked"));
    let did = StoredRecord::query()
        .filter(StoredRecord::subject.eq("/.well-known/did.json"))
        .first()
        .await?
        .unwrap();
    assert_eq!(did.payload["body"], "{\"id\":\"did:web:acme.test\"}");
    let state = SyncState::current().await?.unwrap();
    assert_eq!((state.cursor, state.count), (6, 3));

    let again = follow(Options::default()).await;
    assert_eq!(again.entries, 0);
    assert_eq!(ArchivedRecord::query().count().await?, 0);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_long_feed_is_read_page_by_page(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.page_size(2).issue("c1", "One");
    let _http = certigniter.serve();
    follow(Options::default()).await;

    for id in ["c2", "c3", "c4", "c5", "c6"] {
        certigniter.issue(id, id);
    }
    let outcome = follow(Options::default()).await;

    assert_eq!(outcome.entries, 5);
    assert_eq!(served().await?.len(), 6);
    assert_eq!(SyncState::current().await?.unwrap().cursor, 6);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_feed_with_a_changed_entry_is_refused_and_nothing_is_stored(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let http = certigniter.serve();
    follow(Options::default()).await;
    drop(http);

    certigniter.issue("c2", "Otieno Odhiambo").issue("c3", "Achieng Ouma");
    let _http = certigniter.serve_pages(|mut page| {
        page.data[1].entry.actor = Some("staff".to_owned());
        page
    });
    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(
        matches!(failure, Failure::Untrusted(Untrusted::ChainBreak(3))),
        "{failure}"
    );
    assert_eq!(subjects(&served().await?), ["c1"]);
    assert_eq!(SyncState::current().await?.unwrap().cursor, 1);
    let last = Sync::query().get().await?.pop().unwrap();
    assert_eq!(last.outcome, "failed");
    assert!(last.error.unwrap().contains("chain breaks"));
    Ok(())
}

#[laravel::test(app = app)]
async fn an_entry_dropped_from_the_feed_is_a_gap(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let http = certigniter.serve();
    follow(Options::default()).await;
    drop(http);

    certigniter.issue("c2", "Two").issue("c3", "Three").issue("c4", "Four");
    let _http = certigniter.serve_pages(|mut page| {
        page.data.remove(1);
        page
    });
    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(
        matches!(failure, Failure::Untrusted(Untrusted::Gap { after: 2, found: 4 })),
        "{failure}"
    );
    assert_eq!(served().await?.len(), 1);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_record_signed_by_a_key_nobody_introduced_is_refused(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let http = certigniter.serve();
    follow(Options::default()).await;
    drop(http);

    certigniter.issue("c2", "Two");
    let (stranger, _) = Signer::generate("export-9").unwrap();
    let forged = sign(
        &stranger,
        &serde_json::json!({ "format": 1, "kind": "certificate", "subject": "c2", "version": 1, "status": "issued" }),
    )
    .unwrap();
    let _http = certigniter.serve_pages(move |mut page| {
        page.data[0].record = Some(forged.clone());
        page
    });
    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(
        matches!(&failure, Failure::Untrusted(Untrusted::UnknownKey(kid)) if kid == "export-9"),
        "{failure}"
    );
    assert_eq!(served().await?.len(), 1);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_forged_record_under_a_trusted_key_name_is_refused(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let http = certigniter.serve();
    follow(Options::default()).await;
    drop(http);

    certigniter.issue("c2", "Two");
    let (impostor, _) = Signer::generate("export-1").unwrap();
    let forged = sign(
        &impostor,
        &serde_json::json!({ "format": 1, "kind": "certificate", "subject": "c2", "version": 1, "status": "issued" }),
    )
    .unwrap();
    let _http = certigniter.serve_pages(move |mut page| {
        page.data[0].record = Some(forged.clone());
        page
    });
    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(
        matches!(failure, Failure::Untrusted(Untrusted::BadSignature)),
        "{failure}"
    );
    Ok(())
}

#[laravel::test(app = app)]
async fn a_new_export_key_is_trusted_only_when_a_trusted_one_introduces_it(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let _http = certigniter.serve();
    follow(Options::default()).await;

    certigniter.rotate_key("export-2").issue("c2", "Two");
    follow(Options::default()).await;

    assert_eq!(ExportKey::query().count().await?, 2);
    assert_eq!(served().await?.len(), 2);
    Ok(())
}

#[laravel::test(app = app)]
async fn an_erasure_takes_the_certificate_out_of_service_into_the_archive(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau").issue("c2", "Otieno Odhiambo");
    let _http = certigniter.serve();
    follow(Options::default()).await;

    certigniter.erase("c1");
    let outcome = follow(Options::default()).await;

    assert_eq!(outcome.removed, 1);
    assert_eq!(subjects(&served().await?), ["c2"]);
    let archived = ArchivedRecord::query().get().await?;
    assert_eq!(archived.len(), 1);
    assert_eq!(
        (
            archived[0].subject.as_str(),
            archived[0].cause.as_str(),
            archived[0].actor.as_deref()
        ),
        ("c1", "erased", Some("recipient"))
    );
    assert_eq!(archived[0].version, 1);
    assert!(archived[0].removal_jws.is_some());
    let state = SyncState::current().await?.unwrap();
    assert_eq!(state.count, 1);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_correction_keeps_the_record_it_replaced(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let _http = certigniter.serve();
    follow(Options::default()).await;

    certigniter.correct("c1", "Wanjiru N. Kamau");
    follow(Options::default()).await;

    let record = StoredRecord::query()
        .filter(StoredRecord::subject.eq("c1"))
        .first()
        .await?
        .unwrap();
    assert_eq!(
        (record.version, record.payload["name"].as_str()),
        (2, Some("Wanjiru N. Kamau"))
    );
    let archived = ArchivedRecord::query().get().await?;
    assert_eq!(archived.len(), 1);
    assert_eq!((archived[0].cause.as_str(), archived[0].version), ("corrected", 1));
    Ok(())
}

#[laravel::test(app = app)]
async fn a_correction_changed_again_before_a_sync_still_keeps_the_record_it_replaced(
    _app: Application,
) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let _http = certigniter.serve();
    follow(Options::default()).await;

    // The page brings the correction as its hash alone: the revocation's
    // record replaced it.
    certigniter.correct("c1", "Wanjiru N. Kamau").revoke("c1");
    follow(Options::default()).await;

    let record = StoredRecord::query()
        .filter(StoredRecord::subject.eq("c1"))
        .first()
        .await?
        .unwrap();
    assert_eq!(record.version, 3);
    let archived = ArchivedRecord::query().get().await?;
    assert_eq!(archived.len(), 1);
    assert_eq!((archived[0].cause.as_str(), archived[0].version), ("corrected", 1));
    Ok(())
}

#[laravel::test(app = app)]
async fn a_wipe_at_certigniter_is_held_back_and_revocations_keep_flowing(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10"] {
        certigniter.issue(id, id);
    }
    let _http = certigniter.serve();
    follow(Options::default()).await;

    for id in ["c01", "c02", "c03", "c04", "c05"] {
        certigniter.erase(id);
    }
    certigniter.revoke("c10");
    let outcome = follow(Options::default()).await;

    assert_eq!((outcome.removed, outcome.held), (1, 4));
    assert_eq!(HeldRemoval::query().count().await?, 4);
    assert_eq!(ArchivedRecord::query().count().await?, 1);
    let served = served().await?;
    assert_eq!(served.len(), 9);
    assert_eq!(served.last().unwrap().2.as_deref(), Some("revoked"));
    let state = SyncState::current().await?.unwrap();
    assert_eq!(state.cursor, i64::try_from(certigniter.head_sequence()).unwrap());
    Ok(())
}

#[laravel::test(app = app)]
async fn held_removals_are_applied_once_someone_accepts_them(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10"] {
        certigniter.issue(id, id);
    }
    let _http = certigniter.serve();
    follow(Options::default()).await;
    for id in ["c01", "c02", "c03", "c04", "c05"] {
        certigniter.erase(id);
    }
    follow(Options::default()).await;

    let outcome = follow(Options {
        accept_removals: true,
        ..Options::default()
    })
    .await;

    assert_eq!(outcome.removed, 4);
    assert_eq!(HeldRemoval::query().count().await?, 0);
    assert_eq!(served().await?.len(), 5);
    assert_eq!(ArchivedRecord::query().count().await?, 5);
    assert_eq!(
        SyncState::current().await?.unwrap().count,
        i64::try_from(certigniter.live()).unwrap()
    );

    certigniter.issue("c11", "Eleven");
    follow(Options::default()).await;
    assert_eq!(served().await?.len(), 6);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_held_removal_waits_for_a_decision_whatever_room_the_guard_has_later(
    _app: Application,
) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10"] {
        certigniter.issue(id, id);
    }
    let _http = certigniter.serve();
    follow(Options::default()).await;
    certigniter.erase("c01").erase("c02").erase("c03");
    assert_eq!(follow(Options::default()).await.held, 2);

    // A later sync and a repair could each remove one more, and don't.
    follow(Options::default()).await;
    let repaired = follow(Options {
        repair: true,
        ..Options::default()
    })
    .await;

    assert_eq!((repaired.removed, repaired.held), (0, 2));
    assert_eq!(served().await?.len(), 9);
    let held = HeldRemoval::query().order_by(HeldRemoval::subject.asc()).get().await?;
    assert_eq!(
        held.iter()
            .map(|held| (held.subject.as_str(), held.cause.as_str()))
            .collect::<Vec<_>>(),
        [("c02", "erased"), ("c03", "erased")],
        "a repair doesn't forget why"
    );
    Ok(())
}

#[laravel::test(app = app)]
async fn a_rejected_removal_stays_served_until_certigniter_removes_it_anew(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10"] {
        certigniter.issue(id, id);
    }
    let _http = certigniter.serve();
    follow(Options::default()).await;
    certigniter.erase("c01").erase("c02").erase("c03");
    follow(Options::default()).await;

    assert_eq!(app::held_removals::reject(&["c02".to_owned()]).await?, 1);
    let accepted = follow(Options {
        repair: true,
        accept_removals: true,
    })
    .await;

    // Accepting the rest leaves the rejected one served, and the copy
    // still agrees with the signed head.
    assert_eq!((accepted.removed, accepted.held), (1, 0));
    assert_eq!(served().await?.len(), 8);
    assert!(StoredRecord::certificate("c02").await?.is_some());

    // Removed again at Certigniter, it is a new question.
    certigniter.delete("c02");
    assert_eq!(follow(Options::default()).await.held, 1);
    let held = HeldRemoval::of("c02").await?.unwrap();
    assert_eq!((held.cause.as_str(), held.rejected_at), ("deleted", None));
    assert!(StoredRecord::certificate("c02").await?.is_some());
    Ok(())
}

#[laravel::test(app = app)]
async fn a_held_certificate_that_is_reinstated_is_served_without_ceremony(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05"] {
        certigniter.issue(id, id);
    }
    let _http = certigniter.serve();
    follow(Options::default()).await;
    certigniter.delete("c01").delete("c02").delete("c03");
    follow(Options::default()).await;
    assert_eq!(HeldRemoval::query().count().await?, 2);

    certigniter.issue("c03", "Three, again").issue("c02", "Two, again");
    follow(Options::default()).await;

    assert_eq!(HeldRemoval::query().count().await?, 0);
    assert_eq!(served().await?.len(), 4);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_copy_that_lost_its_place_is_named_and_repaired_from_an_export(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").issue("c3", "Three");
    let _http = certigniter.serve();
    follow(Options::default()).await;

    db::query!("DELETE FROM records WHERE subject = 'c2'").update().await?;
    db::query!("UPDATE sync_states SET count = count + 1").update().await?;
    let (now, hash) = (laravel::now(), "ab".repeat(32));
    db::query!(
        "INSERT INTO records (kind, subject, version, status, hash, jws, payload, created_at, updated_at)
         VALUES ('certificate', 'ghost', 1, 'issued', {hash}, 'x', '{{}}', {now}, {now})"
    )
    .insert()
    .await?;
    certigniter.issue("c4", "Four");
    let failure = sync::run(Options::default()).await.unwrap_err();
    assert!(matches!(failure, Failure::Drifted(_)), "{failure}");
    assert!(
        StoredRecord::query()
            .filter(StoredRecord::subject.eq("c4"))
            .first()
            .await?
            .is_none()
    );

    let repaired = follow(Options {
        repair: true,
        ..Options::default()
    })
    .await;

    assert_eq!(repaired.mode, "repair");
    assert_eq!(subjects(&served().await?), ["c1", "c2", "c3", "c4"]);
    let archived = ArchivedRecord::query().get().await?;
    assert_eq!(
        (archived[0].subject.as_str(), archived[0].cause.as_str()),
        ("ghost", "missing")
    );
    assert_eq!(SyncState::current().await?.unwrap().count, 4);
    follow(Options::default()).await;
    Ok(())
}

#[laravel::test(app = app)]
async fn an_export_part_that_is_not_what_its_manifest_says_is_refused(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let _http = certigniter.serve_parts(|mut part| {
        part.push(0);
        part
    });

    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(failure.to_string().contains("does not match the hash"), "{failure}");
    assert_eq!(StoredRecord::query().count().await?, 0);
    assert!(SyncState::current().await?.is_none());
    Ok(())
}

#[laravel::test(app = support::app_without_https)]
async fn the_api_key_is_never_sent_without_https(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let http = certigniter.serve();

    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(failure.to_string().contains("must start with https://"), "{failure}");
    http.assert_nothing_sent();
    assert_eq!(StoredRecord::query().count().await?, 0);
    Ok(())
}

#[laravel::test(app = app)]
async fn a_record_left_out_of_the_feed_is_refused(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    {
        let _http = certigniter.serve();
        follow(Options::default()).await;
    }
    certigniter.document("/status/1", "application/json", "{}");
    let _http = certigniter.serve_pages(|mut page| {
        for entry in &mut page.data {
            entry.record = None;
        }
        page
    });

    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(
        matches!(failure, Failure::Untrusted(Untrusted::RecordMissing(_))),
        "{failure}"
    );
    assert_eq!(
        StoredRecord::query()
            .filter(StoredRecord::kind.eq("document"))
            .count()
            .await?,
        0
    );
    Ok(())
}

#[laravel::test(app = app)]
async fn an_unreachable_certigniter_is_a_failed_sync_not_a_lost_copy(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let http = certigniter.serve();
    follow(Options::default()).await;
    drop(http);

    let _down = laravel::http::client::fake().with("*", laravel::http::client::failed_connection());
    let failure = sync::run(Options::default()).await.unwrap_err();

    assert!(matches!(failure, Failure::Unreachable(_)), "{failure}");
    assert_eq!(served().await?.len(), 1);
    assert_eq!(Sync::query().filter(Sync::outcome.eq("failed")).count().await?, 1);
    Ok(())
}

#[laravel::test(app = support::unregistered_app)]
async fn a_backup_given_no_id_makes_its_own_the_first_time_and_keeps_it(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let http = certigniter.serve();

    follow(Options::default()).await;
    follow(Options::default()).await;

    let made: Vec<_> = http
        .sent()
        .into_iter()
        .filter(|request| request.url().ends_with("/api/v1/backups"))
        .collect();
    assert_eq!(made.len(), 1, "made once");
    assert_eq!(made[0].data()["name"], "Registrar's server");
    http.assert_sent(|request| {
        request
            .url()
            .contains("/api/v1/backups/01JBACKUPMADEBYTHESERVER0/position")
    });
    Ok(())
}
