//! The commands the organization's IT team runs: sync, status, verify and
//! the archive, whose deletions wait for a code emailed to its owners.

mod support;

use app::models::{ArchivedRecord, LedgerCheck, StoredRecord};
use app::sync::{self, Options};
use laravel::db;
use laravel::http::client::{self, HttpFake};
use laravel::mail::{self, Message};
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use support::{Certigniter, app};

async fn synced(certigniter: &Certigniter) -> HttpFake {
    let http = certigniter.serve();
    sync::run(Options::default()).await.expect("the sync works");
    http
}

fn code_in(text: &str) -> String {
    text.split_whitespace()
        .find(|word| word.len() == 6 && word.chars().all(|character| character.is_ascii_digit()))
        .expect("the email carries a six-digit code")
        .to_owned()
}

#[laravel::test(app = app)]
async fn syncing_says_what_it_did(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let _http = certigniter.serve();

    app.command("backup:sync")
        .await
        .assert_successful()
        .assert_error_output_contains("Synced from a full export");
    certigniter.issue("c3", "Three");
    app.command("backup:sync")
        .await
        .assert_successful()
        .assert_error_output_contains("Synced from the change feed: 1 change(s)");
}

#[laravel::test(app = app)]
async fn a_sync_that_cannot_trust_what_it_got_fails_loudly(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let http = certigniter.serve();
    app.command("backup:sync").await.assert_successful();
    drop(http);

    certigniter.issue("c2", "Two");
    let _http = certigniter.serve_pages(|mut page| {
        page.data[0].entry.actor = Some("staff".to_owned());
        page
    });
    let command = app.command("backup:sync").await;

    command.assert_exit_code(1);
    command.assert_error_output_contains("chain breaks");
}

#[laravel::test(app = app)]
async fn held_removals_are_flagged_until_someone_accepts_them(app: Application) {
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05"] {
        certigniter.issue(id, id);
    }
    let _http = certigniter.serve();
    app.command("backup:sync").await.assert_successful();
    certigniter.erase("c01").erase("c02").erase("c03");

    app.command("backup:sync")
        .await
        .assert_successful()
        .assert_error_output_contains("2 removal(s) are held back")
        .assert_error_output_contains("--accept-removals");
    app.command("backup:status")
        .await
        .assert_exit_code(1)
        .assert_output_contains("Removals held back: 2");
    app.command("backup:sync --accept-removals")
        .await
        .assert_successful()
        .assert_error_output_contains("2 removed");
    app.command("backup:status")
        .await
        .assert_successful()
        .assert_output_contains("Removals held back: 0");
}

fn subjects(mail: &laravel::mail::MailFake) -> Vec<String> {
    mail.sent::<Message>()
        .iter()
        .map(|message| message.subject().to_owned())
        .collect()
}

#[laravel::test(app = app)]
async fn held_removals_are_alerted_once_reminded_daily_and_resolved(app: Application) {
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05"] {
        certigniter.issue(id, id);
    }
    let http = certigniter.serve();
    app.command("backup:sync").await.assert_successful();
    certigniter.erase("c01").erase("c02").erase("c03");
    app.command("backup:sync").await.assert_successful();
    let mail = mail::fake();

    app.command("backup:alerts")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("removals_held");
    app.command("backup:alerts").await.assert_exit_code(1);
    assert_eq!(
        subjects(&mail),
        ["Removals are waiting for a decision (Acme Academy's backup)"],
        "told once, not every five minutes"
    );
    assert!(mail.sent::<Message>()[0].has_to("it@acme.test"));
    assert!(
        mail.sent::<Message>()[0]
            .text()
            .unwrap()
            .contains("2 removal(s) are held back")
    );
    http.assert_sent(|request| {
        request.url() == support::ALERT_WEBHOOK
            && request.data()["kind"] == "removals_held"
            && request.data()["state"] == "opened"
    });

    app.travel(25.hours());
    app.command("backup:sync").await.assert_successful();
    app.command("backup:alerts").await.assert_exit_code(1);
    assert_eq!(subjects(&mail).len(), 2, "reminded after a day");

    app.command("backup:sync --accept-removals").await.assert_successful();
    app.command("backup:alerts")
        .await
        .assert_successful()
        .assert_error_output_contains("Nothing needs attention");
    assert_eq!(
        subjects(&mail).last().unwrap(),
        "Resolved: Removals are waiting for a decision (Acme Academy's backup)"
    );
}

#[laravel::test(app = app)]
async fn an_hour_without_certigniter_tells_how_to_switch_over(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let http = certigniter.serve();
    app.command("backup:sync").await.assert_successful();
    drop(http);
    let _down = laravel::http::client::fake().with("certigniter.test/*", laravel::http::client::response().status(503));
    let mail = mail::fake();

    app.travel(30.minutes());
    app.command("backup:sync").await.assert_exit_code(1);
    app.command("backup:alerts").await.assert_successful();
    assert!(subjects(&mail).is_empty(), "half an hour is not yet a problem");

    app.travel(31.minutes());
    app.command("backup:sync").await.assert_exit_code(1);
    app.command("backup:alerts")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("certigniter_down");
    let sent = mail.sent::<Message>();
    assert_eq!(
        sent[0].subject(),
        "Certigniter is not answering (Acme Academy's backup)"
    );
    let text = sent[0].text().unwrap();
    assert!(text.contains("https://backup.credentials.acme.test"), "{text}");
    assert!(text.contains("Point your verification domain"), "{text}");
}

#[laravel::test(app = app)]
async fn a_failed_verify_is_alerted(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let _http = synced(&certigniter).await;
    let mail = mail::fake();
    db::query!("DELETE FROM records WHERE subject = 'c1'").update().await?;

    app.command("backup:verify").await.assert_exit_code(1);

    assert_eq!(
        subjects(&mail),
        ["The backup found a problem in its copy (Acme Academy's backup)"]
    );
    assert!(
        mail.sent::<Message>()[0]
            .text()
            .unwrap()
            .contains("backup:sync --repair")
    );
    Ok(())
}

#[laravel::test(app = app)]
async fn status_says_how_the_backup_stands(app: Application) {
    app.command("backup:status")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("has not synced yet");

    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let _http = certigniter.serve();
    app.command("backup:sync").await.assert_successful();
    certigniter.erase("c2");
    app.command("backup:sync").await.assert_successful();

    app.command("backup:status")
        .await
        .assert_successful()
        .assert_output_contains("Certificates served: 1")
        .assert_output_contains("Change log position: 3")
        .assert_output_contains("Archived: 1")
        .assert_output_contains("recipient's request to be emptied: 1")
        .assert_output_contains("Last attempt: ok (feed)");
}

#[laravel::test(app = app)]
async fn verify_passes_a_sound_copy(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let _http = synced(&certigniter).await;

    app.command("backup:verify")
        .await
        .assert_successful()
        .assert_error_output_contains("2 records check out");
}

#[laravel::test(app = app)]
async fn verify_finds_a_record_changed_in_storage(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let _http = synced(&certigniter).await;
    let other = Certigniter::new();
    other.issue("c1", "Someone Else");
    let jws = other.page(0).data[0].record.clone().unwrap();
    db::query!("UPDATE records SET jws = {jws} WHERE subject = 'c1'")
        .update()
        .await?;

    let command = app.command("backup:verify").await;

    command.assert_exit_code(1);
    command.assert_error_output_contains("c1:");
    Ok(())
}

#[laravel::test(app = app)]
async fn verify_finds_a_record_removed_from_storage(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let _http = synced(&certigniter).await;
    db::query!("DELETE FROM records WHERE subject = 'c2'").update().await?;

    app.command("backup:verify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("the records hold 1 certificates where the last sync left 2")
        .assert_error_output_contains("backup:sync --repair");
    Ok(())
}

#[laravel::test(app = app)]
async fn verify_finds_a_file_that_does_not_lead_to_its_anchor(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One");
    let _http = synced(&certigniter).await;
    let other = "cd".repeat(32);
    db::query!("UPDATE records SET file_sha256 = {other} WHERE subject = 'c1'")
        .update()
        .await?;

    app.command("backup:verify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("does not lead to the anchored root");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_sync_checks_new_anchors_against_the_xrp_ledger(_app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let http = synced(&certigniter).await;

    http.assert_sent(|request| {
        request.url().starts_with("https://s.altnet.rippletest.net")
            && request.data()["params"][0]["transaction"] == support::transaction_of("c1")
    });
    let outcomes: Vec<String> = LedgerCheck::query()
        .get()
        .await?
        .into_iter()
        .map(|check| check.outcome)
        .collect();
    assert_eq!(outcomes, ["confirmed", "confirmed"]);

    // Looked up once: the ledger can't change a validated transaction.
    sync::run(Options::default()).await.expect("the sync works");
    assert_eq!(
        http.sent()
            .iter()
            .filter(|request| request.url().starts_with("https://s.altnet"))
            .count(),
        2
    );
    Ok(())
}

#[laravel::test(app = app)]
async fn verify_names_an_anchor_the_xrp_ledger_does_not_hold(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").forge_anchor("c2");
    let _http = synced(&certigniter).await;

    app.command("backup:verify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(&format!(
            "anchor {} on the XRP Ledger: it carries another root",
            support::transaction_of("c2")
        ));
}

#[laravel::test(app = app)]
async fn verify_asks_the_xrp_ledger_again_about_a_sample(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let http = synced(&certigniter).await;
    let before = http.sent().len();

    app.command("backup:verify --ledger --sample 5")
        .await
        .assert_successful()
        .assert_output_contains("The XRP Ledger confirmed 2 anchor(s).");
    assert_eq!(http.sent().len(), before + 2);
}

#[laravel::test(app = app)]
async fn the_archive_lists_what_left_and_marks_a_recipients_erasure(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").issue("c3", "Three");
    let _http = synced(&certigniter).await;
    certigniter.correct("c3", "Three, corrected").erase("c1");
    sync::run(Options::default()).await.unwrap();

    app.command("archive:list")
        .await
        .assert_successful()
        .assert_output_contains("c1  version 1  erased (recipient's erasure request)")
        .assert_output_contains("c3  version 1  corrected");
}

#[laravel::test(app = app)]
async fn an_empty_archive_says_so(app: Application) {
    app.command("archive:list")
        .await
        .assert_successful()
        .assert_output_contains("The archive is empty");
}

#[laravel::test(app = app)]
async fn restoring_sends_the_signed_record_for_an_owner_to_confirm(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let http = synced(&certigniter).await;
    certigniter.erase("c1");
    sync::run(Options::default()).await.unwrap();
    let archived = ArchivedRecord::query().first().await?.unwrap();

    app.command("archive:restore c1")
        .await
        .assert_successful()
        .assert_error_output_contains("Once an Owner confirms it there");

    http.assert_sent(|request| {
        request.url().ends_with("/api/v1/certificate-restorations")
            && request.has_header("authorization", "Bearer cig_backups_test")
            && request.data()["record"] == archived.jws.as_str()
    });
    assert!(StoredRecord::certificate("c1").await?.is_none());

    app.command("archive:restore nobody")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("not in the archive");
    Ok(())
}

#[laravel::test(app = app)]
async fn the_health_check_asks_the_server_on_this_machine(app: Application) {
    {
        let http = client::fake().with("127.0.0.1:8080/up", client::response().status(200));
        app.command("backup:health")
            .await
            .assert_successful()
            .assert_error_output_contains("The server answers");
        http.assert_sent(|request| request.url() == "http://127.0.0.1:8080/up");
    }

    let _http = client::fake().with("127.0.0.1:9000/up", client::response().status(503));
    app.command("backup:health --port 9000")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("answered 503");
}

#[laravel::test(app = app)]
async fn emptying_the_archive_needs_a_code_emailed_to_its_owners(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").issue("c3", "Three");
    let _http = synced(&certigniter).await;
    certigniter.erase("c1");
    sync::run(Options::default()).await.unwrap();
    assert_eq!(ArchivedRecord::query().count().await?, 1);
    let mail = mail::fake();

    app.command("archive:empty")
        .await
        .assert_successful()
        .assert_error_output_contains("emailed to 2 owner(s)");

    let sent = mail.sent::<Message>();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].has_to("registrar@acme.test") && sent[1].has_to("dean@acme.test"));
    assert_eq!(
        ArchivedRecord::query().count().await?,
        1,
        "nothing is deleted by asking"
    );

    let code = code_in(sent[0].text().unwrap());
    app.command("archive:empty --code 000000")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("wrong, already used");
    assert_eq!(ArchivedRecord::query().count().await?, 1);

    app.command(&format!("archive:empty --code {code}"))
        .await
        .assert_successful()
        .assert_error_output_contains("1 archived record(s) deleted");
    assert_eq!(ArchivedRecord::query().count().await?, 0);

    app.command(&format!("archive:empty --code {code}"))
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("already used");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_code_can_not_be_guessed_at(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").issue("c3", "Three");
    let _http = synced(&certigniter).await;
    certigniter.erase("c1");
    sync::run(Options::default()).await.unwrap();
    let mail = mail::fake();

    app.command("archive:empty").await.assert_successful();
    let first = code_in(mail.sent::<Message>()[0].text().unwrap());
    app.command("archive:empty").await.assert_successful();
    let second = code_in(mail.sent::<Message>()[2].text().unwrap());

    app.command(&format!("archive:empty --code {first}"))
        .await
        .assert_exit_code(1);
    assert_eq!(
        ArchivedRecord::query().count().await?,
        1,
        "asking again leaves only the newest code working"
    );

    let wrong = if second == "000000" { "111111" } else { "000000" };
    for _ in 0..4 {
        app.command(&format!("archive:empty --code {wrong}"))
            .await
            .assert_exit_code(1);
    }
    app.command(&format!("archive:empty --code {second}"))
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("tried five times");
    assert_eq!(
        ArchivedRecord::query().count().await?,
        1,
        "after five tries even the right code is refused"
    );
    Ok(())
}

#[laravel::test(app = app)]
async fn a_code_works_only_for_what_it_was_sent_for(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").issue("c3", "Three");
    let _http = synced(&certigniter).await;
    certigniter.erase("c1");
    sync::run(Options::default()).await.unwrap();
    let mail = mail::fake();

    app.command("archive:empty --certificate c9").await.assert_successful();
    let code = code_in(mail.sent::<Message>()[0].text().unwrap());

    app.command(&format!("archive:empty --code {code}"))
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("other certificates");
    app.command(&format!("archive:empty --certificate c1 --code {code}"))
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("other certificates");
    assert_eq!(ArchivedRecord::query().count().await?, 1);

    app.command(&format!("archive:empty --certificate c9 --code {code}"))
        .await
        .assert_successful();
    assert_eq!(ArchivedRecord::query().count().await?, 1, "c9 was never in the archive");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_code_expires_after_ten_minutes(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two");
    let _http = synced(&certigniter).await;
    certigniter.erase("c1");
    sync::run(Options::default()).await.unwrap();
    let mail = mail::fake();
    app.command("archive:empty").await.assert_successful();
    let code = code_in(mail.sent::<Message>()[0].text().unwrap());

    app.travel(11.minutes());

    app.command(&format!("archive:empty --code {code}"))
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("older than ten minutes");
    assert_eq!(ArchivedRecord::query().count().await?, 1);
    Ok(())
}
