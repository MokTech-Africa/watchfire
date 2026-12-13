//! The admin panel: off until there is an admin, behind each admin's own
//! sign-in, the accounts themselves, and
//! the commands' actions from a page (sync, repair, verify, decide on held
//! removals, restore, empty the archive with the emailed code).

mod support;

use app::models::{Admin, AdminEvent, ArchivedRecord, HeldRemoval, Panel, SyncState};
use app::sync::{self, Options};
use laravel::http::client::Attachment;
use laravel::mail::{self, Message};
use laravel::testing::TestRequest;
use laravel::testing::prelude::*;
use serde_json::json;
use support::{ADMIN_PASSWORD, Certigniter, app};

/// A request as an admin who signed in.
fn admin(request: TestRequest, me: &Admin) -> TestRequest {
    request.acting_as(me)
}

fn code_in(text: &str) -> String {
    text.split_whitespace()
        .find(|word| word.len() == 6 && word.chars().all(|character| character.is_ascii_digit()))
        .expect("the email carries a six-digit code")
        .to_owned()
}

#[laravel::test(app = app)]
async fn without_an_admin_the_panel_is_off(app: Application) {
    app.get("/admin/login").await.assert_not_found();
    app.get("/admin").await.assert_not_found();
    app.post("/admin/login")
        .form([("email", "ada@acme.test"), ("password", ADMIN_PASSWORD)])
        .await
        .assert_not_found();
}

#[laravel::test(app = app)]
async fn each_admin_signs_in_with_their_own_account(app: Application) {
    let me = support::admin().await;
    app.get("/admin").await.assert_redirect_to("/admin/login");
    app.get("/admin/archive").await.assert_redirect_to("/admin/login");
    app.post("/admin/syncs").await.assert_redirect_to("/admin/login");

    app.get("/admin/login")
        .await
        .assert_ok()
        .assert_see("Sign in")
        .assert_see("Email address")
        .assert_header("x-robots-tag", "noindex, nofollow");
    app.post("/admin/login")
        .form([("email", "ada@acme.test"), ("password", "wrong horse battery")])
        .await
        .assert_invalid(&["email"]);
    app.post("/admin/login")
        .form([("email", "not an address"), ("password", "")])
        .await
        .assert_invalid(&["email", "password"]);
    app.post("/admin/login")
        .form([("email", "ADA@acme.test"), ("password", ADMIN_PASSWORD)])
        .await
        .assert_redirect_to("/admin")
        .assert_authenticated_as(&me);
    assert!(
        Admin::by_email("ada@acme.test")
            .await
            .unwrap()
            .unwrap()
            .signed_in_at
            .is_some()
    );

    admin(app.post("/admin/logout"), &me)
        .await
        .assert_redirect_to("/admin/login")
        .assert_guest();
}

#[laravel::test(app = app)]
async fn admins_add_and_remove_each_other_but_not_themselves(app: Application) {
    let me = support::admin().await;
    let grace = support::admin_named("Grace Hopper", "grace@acme.test").await;

    app.get("/admin/admins").await.assert_redirect_to("/admin/login");
    admin(app.get("/admin/admins"), &me)
        .await
        .assert_ok()
        .assert_see("Ada Registrar")
        .assert_see("grace@acme.test")
        .assert_see("Add an admin");

    admin(app.post("/admin/admins"), &me)
        .form([
            ("name", "Alan Turing"),
            ("email", "grace@acme.test"),
            ("password", "short"),
            ("password_confirmation", "other"),
        ])
        .await
        .assert_invalid_in("new_admin", &["email", "password"]);
    admin(app.post("/admin/admins"), &me)
        .form([
            ("name", "Alan Turing"),
            ("email", "Alan@acme.test"),
            ("password", "a long enough password"),
            ("password_confirmation", "a long enough password"),
        ])
        .await
        .assert_redirect_to("/admin/admins");
    let alan = Admin::by_email("alan@acme.test").await.unwrap().unwrap();
    app.post("/admin/login")
        .form([("email", "alan@acme.test"), ("password", "a long enough password")])
        .await
        .assert_authenticated_as(&alan);

    app.delete(format!("/admin/admins/{}", me.public_id))
        .acting_as(&me)
        .await
        .assert_session_has(
            "flash",
            json!({ "tone": "error", "message": "You can't remove yourself. Ask another admin, or run `admin:remove` on the server." }),
        );
    admin(app.delete("/admin/admins/01JNOBODY000000000000000000"), &me)
        .await
        .assert_not_found();
    app.delete(format!("/admin/admins/{}", grace.public_id))
        .await
        .assert_redirect_to("/admin/login");
    app.delete(format!("/admin/admins/{}", grace.public_id))
        .acting_as(&me)
        .await
        .assert_redirect_to("/admin/admins");
    assert!(Admin::by_email("grace@acme.test").await.unwrap().is_none());
    app.post("/admin/login")
        .form([("email", "grace@acme.test"), ("password", ADMIN_PASSWORD)])
        .await
        .assert_invalid(&["email"]);
}

#[laravel::test(app = app)]
async fn an_admin_changes_their_own_password(app: Application) {
    let me = support::admin().await;

    app.put("/admin/account/password")
        .await
        .assert_redirect_to("/admin/login");
    admin(app.put("/admin/account/password"), &me)
        .form([
            ("current_password", "not my password"),
            ("password", "a brand new password"),
            ("password_confirmation", "a brand new password"),
        ])
        .await
        .assert_invalid_in("password", &["current_password"]);
    admin(app.put("/admin/account/password"), &me)
        .form([
            ("current_password", ADMIN_PASSWORD),
            ("password", "a brand new password"),
            ("password_confirmation", "a brand new password"),
        ])
        .await
        .assert_redirect_to("/admin/admins");

    app.post("/admin/login")
        .form([("email", "ada@acme.test"), ("password", ADMIN_PASSWORD)])
        .await
        .assert_invalid(&["email"]);
    app.post("/admin/login")
        .form([("email", "ada@acme.test"), ("password", "a brand new password")])
        .await
        .assert_redirect_to("/admin");
}

#[laravel::test(app = app)]
async fn the_overview_says_how_the_copy_stands_and_syncs_on_request(app: Application) {
    let me = support::admin().await;
    let certigniter = Certigniter::new();
    certigniter.issue("AC-1", "Ada Lovelace").issue("AC-2", "Grace Hopper");
    let _http = certigniter.serve();

    admin(app.get("/admin"), &me)
        .await
        .assert_ok()
        .assert_see("This backup has not synced yet")
        .assert_see("Sync now")
        .assert_header("cache-control", "no-store");

    admin(app.post("/admin/syncs"), &me)
        .await
        .assert_redirect_to("/admin")
        .assert_session_has(
            "flash",
            json!({ "tone": "success", "message": "Took a full copy from Certigniter, then applied 0 changes." }),
        );
    assert_eq!(SyncState::current().await.unwrap().unwrap().cursor, 2);

    admin(app.get("/admin"), &me)
        .await
        .assert_ok()
        .assert_see("In step with Certigniter")
        .assert_dont_see("has not synced yet")
        .assert_see("Certificates served");

    // A repair takes a new export, as the command does.
    admin(app.post("/admin/syncs"), &me)
        .form([("repair", "1")])
        .await
        .assert_session_has(
            "flash",
            json!({ "tone": "success", "message": "Repaired from a new export, then applied 0 changes: 0 removed." }),
        );
    admin(app.get("/admin/syncs"), &me)
        .await
        .assert_ok()
        .assert_see("Repair")
        .assert_see("Changes");

    admin(app.post("/admin/verifications"), &me)
        .await
        .assert_redirect_to("/admin")
        .assert_session_has("verification", json!({ "checked": 2, "problems": [], "ok": true }));
}

/// Ten certificates, three of them erased at Certigniter: the guard lets
/// one go and holds c02 and c03 back. Returns the admin to decide.
async fn with_two_held(certigniter: &Certigniter) -> Admin {
    for id in ["c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10"] {
        certigniter.issue(id, &format!("Holder of {id}"));
    }
    sync::run(Options::default()).await.unwrap();
    for id in ["c01", "c02", "c03"] {
        certigniter.erase(id);
    }
    sync::run(Options::default()).await.unwrap();
    assert_eq!(HeldRemoval::query().count().await.unwrap(), 2);
    support::admin().await
}

async fn held(subject: &str) -> Option<HeldRemoval> {
    HeldRemoval::of(subject).await.unwrap()
}

#[laravel::test(app = app)]
async fn held_removals_are_listed_and_decided_on_one_at_a_time(app: Application) {
    let certigniter = Certigniter::new();
    let http = certigniter.serve();
    let me = with_two_held(&certigniter).await;

    app.get("/admin/held-removals").await.assert_redirect_to("/admin/login");
    app.post("/admin/removal-acceptances")
        .await
        .assert_redirect_to("/admin/login");
    app.post("/admin/removal-rejections")
        .await
        .assert_redirect_to("/admin/login");
    app.post("/admin/held-removals/c02/restoration")
        .await
        .assert_redirect_to("/admin/login");

    admin(app.get("/admin"), &me)
        .await
        .assert_see("2 removals are held back")
        .assert_see("Review removals");
    admin(app.get("/admin/held-removals"), &me)
        .await
        .assert_ok()
        .assert_see("Holder of c02")
        .assert_see("Holder of c03")
        .assert_see("Erased at a recipient")
        .assert_dont_see("Holder of c04");
    admin(app.get("/admin/held-removals?q=c03"), &me)
        .await
        .assert_see("Holder of c03")
        .assert_dont_see("Holder of c02");
    admin(app.get("/admin/held-removals?cause=deleted"), &me)
        .await
        .assert_see("Nothing matches");

    // Nothing chosen decides nothing.
    admin(app.post("/admin/removal-acceptances"), &me)
        .await
        .assert_redirect_to("/admin/held-removals")
        .assert_session_has(
            "flash",
            json!({ "tone": "error", "message": "Choose at least one removal first." }),
        );
    assert_eq!(HeldRemoval::query().count().await.unwrap(), 2);

    // Accepting one: it leaves the served records for the archive.
    admin(app.post("/admin/removal-acceptances"), &me)
        .form([("only", "c02")])
        .await
        .assert_redirect_to("/admin/held-removals")
        .assert_session_has(
            "flash",
            json!({ "tone": "success", "message": "1 removal accepted and moved to the archive." }),
        );
    assert!(held("c02").await.is_none());
    app.get("/verified-certificates/c02").await.assert_not_found();
    assert_eq!(ArchivedRecord::query().count().await.unwrap(), 2);

    // Rejecting the other: it stays served, and stops waiting.
    admin(app.post("/admin/removal-rejections"), &me)
        .form([("subjects[]", "c03")])
        .await
        .assert_redirect_to("/admin/held-removals");
    assert!(held("c03").await.unwrap().rejected_at.is_some());
    app.get("/verified-certificates/c03").await.assert_ok();
    admin(app.get("/admin"), &me)
        .await
        .assert_dont_see("held back")
        .assert_see("1 rejected, still served.");
    admin(app.get("/admin/held-removals"), &me)
        .await
        .assert_see("Nothing is held back");
    admin(app.get("/admin/held-removals?status=rejected"), &me)
        .await
        .assert_see("Holder of c03")
        .assert_see("Ask to restore");

    // Syncs and repairs leave a rejected removal served, and the copy still
    // agrees with Certigniter's signed head.
    sync::run(Options {
        repair: true,
        accept_removals: true,
    })
    .await
    .unwrap();
    app.get("/verified-certificates/c03").await.assert_ok();

    // Asking Certigniter to restore it sends the record this server kept.
    admin(app.post("/admin/held-removals/c02/restoration"), &me)
        .await
        .assert_session_has(
            "flash",
            json!({ "tone": "error", "message": "c02 has no rejected removal." }),
        );
    admin(app.post("/admin/held-removals/c03/restoration"), &me)
        .await
        .assert_redirect_to("/admin/held-removals?status=rejected");
    assert!(
        http.sent()
            .iter()
            .any(|request| request.url().ends_with("/api/v1/certificate-restorations"))
    );
    assert!(held("c03").await.unwrap().restoration_requested_at.is_some());
    admin(app.get("/admin/held-removals?status=rejected"), &me)
        .await
        .assert_see("Ask again");

    // A rejected removal can still be accepted after all.
    admin(app.post("/admin/removal-acceptances"), &me)
        .form([("only", "c03"), ("status", "rejected")])
        .await
        .assert_redirect_to("/admin/held-removals?status=rejected");
    assert_eq!(HeldRemoval::query().count().await.unwrap(), 0);
    app.get("/verified-certificates/c03").await.assert_not_found();
}

#[laravel::test(app = app)]
async fn every_held_removal_that_matches_can_be_decided_at_once(app: Application) {
    let certigniter = Certigniter::new();
    let _http = certigniter.serve();
    let me = with_two_held(&certigniter).await;

    // "All that match" follows the list's filter, not the rows ticked.
    admin(app.post("/admin/removal-rejections"), &me)
        .form([("everything", "1"), ("q", "c03"), ("subjects[]", "c02")])
        .await
        .assert_redirect_to("/admin/held-removals?q=c03");
    assert!(held("c02").await.unwrap().rejected_at.is_none());
    assert!(held("c03").await.unwrap().rejected_at.is_some());

    // Every waiting one leaves the rejected one alone.
    admin(app.post("/admin/removal-acceptances"), &me)
        .form([("everything", "1")])
        .await
        .assert_session_has(
            "flash",
            json!({ "tone": "success", "message": "1 removal accepted and moved to the archive." }),
        );
    assert!(held("c02").await.is_none());
    assert!(held("c03").await.is_some());

    admin(app.post("/admin/removal-acceptances"), &me)
        .form([("only", "c".repeat(65).as_str())])
        .await
        .assert_invalid(&["only"]);
}

#[laravel::test(app = app)]
async fn the_certificates_served_are_listed_searched_and_filtered(app: Application) {
    let me = support::admin().await;
    let certigniter = Certigniter::new();
    certigniter
        .issue("c1", "Ada Lovelace")
        .issue("c2", "Grace Hopper")
        .issue("c3", "Alan Turing")
        .revoke("c2");
    let _http = certigniter.serve();
    sync::run(Options::default()).await.unwrap();

    app.get("/admin/certificates").await.assert_redirect_to("/admin/login");
    admin(app.get("/admin/certificates"), &me)
        .await
        .assert_ok()
        .assert_see("Ada Lovelace")
        .assert_see("Grace Hopper")
        .assert_see("Alan Turing")
        .assert_see("AC-c1")
        .assert_see("Showing");
    admin(app.get("/admin/certificates?status=revoked"), &me)
        .await
        .assert_see("Grace Hopper")
        .assert_dont_see("Ada Lovelace");
    admin(app.get("/admin/certificates?status=issued"), &me)
        .await
        .assert_see("Ada Lovelace")
        .assert_dont_see("Grace Hopper");
    admin(app.get("/admin/certificates?q=turing"), &me)
        .await
        .assert_see("Alan Turing")
        .assert_dont_see("Ada Lovelace");
    admin(app.get("/admin/certificates?q=AC-c1"), &me)
        .await
        .assert_see("Ada Lovelace")
        .assert_dont_see("Alan Turing");
    admin(app.get("/admin/certificates?q=nobody&page=7"), &me)
        .await
        .assert_ok()
        .assert_see("Nothing matches");
    // A page past the last shows the last.
    admin(app.get("/admin/certificates?page=7"), &me)
        .await
        .assert_ok()
        .assert_see("Ada Lovelace");
}

#[laravel::test(app = app)]
async fn the_sync_history_is_filtered_by_outcome_and_kind(app: Application) {
    let me = support::admin().await;
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Ada Lovelace");
    {
        let _http = certigniter.serve();
        sync::run(Options::default()).await.unwrap();
    }
    let _down = laravel::http::client::fake();
    sync::run(Options::default()).await.unwrap_err();

    admin(app.get("/admin/syncs"), &me)
        .await
        .assert_ok()
        .assert_see("Full copy")
        .assert_see("Failed");
    admin(app.get("/admin/syncs?outcome=failed"), &me)
        .await
        .assert_see("chip-bad")
        .assert_dont_see("chip-ok");
    admin(app.get("/admin/syncs?outcome=ok&mode=export"), &me)
        .await
        .assert_see("chip-ok")
        .assert_dont_see("chip-bad");
    admin(app.get("/admin/syncs?mode=repair"), &me)
        .await
        .assert_see("Nothing matches");
}

/// The settings form as the page sends it, with `changes` over the defaults.
fn settings_form(changes: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut form = vec![
        ("_method", "PUT"),
        ("title", "Verification backup"),
        ("logo", "mark"),
        ("navigation", "top"),
        ("pinned", "yes"),
        ("bar", "light"),
        ("mode", "light"),
        ("accent", ""),
        ("accent_custom", "#171615"),
        ("tone", "umber"),
        ("density", "comfortable"),
        ("per_page", "50"),
    ];
    for (name, value) in changes {
        form.retain(|(field, _)| field != name);
        form.push((name, value));
    }
    form
}

#[laravel::test(app = app)]
async fn the_panel_is_made_the_organizations_own_on_the_settings_page(app: Application) {
    let me = support::admin().await;
    app.get("/admin/settings").await.assert_redirect_to("/admin/login");
    app.post("/admin/settings")
        .form(settings_form(&[]))
        .await
        .assert_redirect_to("/admin/login");

    admin(app.get("/admin/settings"), &me)
        .await
        .assert_ok()
        .assert_see("data-mode=\"light\"")
        .assert_see("data-navigation=\"top\" data-pinned=\"yes\"")
        .assert_see("Accent colour")
        .assert_see("registrar@acme.test, dean@acme.test")
        .assert_dont_see("--accent:");

    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[
            ("title", "Registry backup"),
            ("navigation", "side"),
            ("pinned", "no"),
            ("bar", "accent"),
            ("mode", "dark"),
            ("accent", "custom"),
            ("accent_custom", "#BE123C"),
            ("tone", "sage"),
            ("density", "compact"),
            ("per_page", "25"),
        ]))
        .await
        .assert_redirect_to("/admin/settings")
        .assert_session_has("flash", json!({ "tone": "success", "message": "Settings saved." }));
    let panel = Panel::current().await.unwrap();
    assert_eq!(
        (panel.title.as_str(), panel.navigation.as_str(), panel.mode.as_str()),
        ("Registry backup", "side", "dark")
    );
    assert_eq!((panel.accent.as_deref(), panel.per_page), (Some("#be123c"), 25));

    // Every page wears it, the sign-in page too.
    admin(app.get("/admin"), &me)
        .await
        .assert_see("Registry backup")
        .assert_see("data-mode=\"dark\" data-tone=\"sage\" data-bar=\"accent\" data-density=\"compact\"")
        .assert_see("data-navigation=\"side\" data-pinned=\"no\"")
        .assert_see("--accent: #be123c")
        .assert_see("--on-accent: #ffffff");
    app.get("/admin/login")
        .await
        .assert_see("Registry backup")
        .assert_see("data-mode=\"dark\"");

    // A preset colour is saved as it is, and the panel's own blue as none.
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[("accent", "#0f766e")]))
        .await
        .assert_redirect_to("/admin/settings");
    assert_eq!(Panel::current().await.unwrap().accent.as_deref(), Some("#0f766e"));
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[]))
        .await
        .assert_redirect_to("/admin/settings");
    let reset = Panel::current().await.unwrap();
    assert_eq!(
        (reset.accent, reset.tone.as_str(), reset.mode.as_str()),
        (None, "umber", "light")
    );
    admin(app.get("/admin"), &me).await.assert_dont_see("--accent:");

    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[
            ("mode", "midnight"),
            ("navigation", "bottom"),
            ("pinned", "sometimes"),
            ("accent", "red"),
            ("accent_custom", "javascript:alert(1)"),
            ("per_page", "5000"),
        ]))
        .await
        .assert_invalid(&["mode", "navigation", "pinned", "accent", "accent_custom", "per_page"]);
}

#[laravel::test(app = app)]
async fn the_panel_wears_an_uploaded_logo_or_the_one_certigniter_sent(app: Application) {
    let me = support::admin().await;
    app.get("/admin/logo").await.assert_not_found();

    // Choosing an upload needs one, and Certigniter's logo needs to have come.
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[("logo", "upload")]))
        .await
        .assert_invalid(&["logo_file"]);
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[("logo", "organization")]))
        .await
        .assert_invalid(&["logo"]);
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[]))
        .attach("logo_file", Attachment::fake("logo.png", 2_000))
        .await
        .assert_invalid(&["logo_file"]);

    // An uploaded image is used at once, whichever choice was ticked.
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[]))
        .attach("logo_file", Attachment::fake_image("logo.png", 240, 80))
        .await
        .assert_redirect_to("/admin/settings");
    assert_eq!(Panel::current().await.unwrap().logo, "upload");
    app.get("/admin/logo")
        .await
        .assert_ok()
        .assert_header("content-type", "image/png")
        .assert_header("x-content-type-options", "nosniff");
    admin(app.get("/admin"), &me).await.assert_see("src=\"/admin/logo?v=");
    app.get("/admin/login").await.assert_see("src=\"/admin/logo?v=");

    // Back to the panel's mark: the image is kept for another time.
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[("logo", "mark")]))
        .await
        .assert_redirect_to("/admin/settings");
    admin(app.get("/admin"), &me)
        .await
        .assert_dont_see("src=\"/admin/logo?v=");
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[("logo", "upload")]))
        .await
        .assert_redirect_to("/admin/settings");
}

#[laravel::test(app = app)]
async fn lists_show_as_many_rows_as_the_settings_say(app: Application) {
    let me = support::admin().await;
    let certigniter = Certigniter::new();
    for index in 0..30 {
        certigniter.issue(&format!("c{index:02}"), "Ada Lovelace");
    }
    let _http = certigniter.serve();
    sync::run(Options::default()).await.unwrap();

    admin(app.get("/admin/certificates"), &me)
        .await
        .assert_see("Showing 1–30 of 30");
    admin(app.post("/admin/settings"), &me)
        .form(settings_form(&[("per_page", "25")]))
        .await
        .assert_redirect_to("/admin/settings");
    admin(app.get("/admin/certificates"), &me)
        .await
        .assert_see("Showing 1–25 of 30")
        .assert_see("Page 1 of 2");
    admin(app.get("/admin/certificates?page=2"), &me)
        .await
        .assert_see("Showing 26–30 of 30");
}

#[laravel::test(app = app)]
async fn the_archive_is_listed_restored_and_emptied_with_the_emailed_code(app: Application) {
    let me = support::admin().await;
    let certigniter = Certigniter::new();
    certigniter
        .issue("c1", "Ada Lovelace")
        .issue("c2", "Grace Hopper")
        .issue("c3", "Alan Turing");
    let http = certigniter.serve();
    sync::run(Options::default()).await.unwrap();
    certigniter.erase("c1");
    sync::run(Options::default()).await.unwrap();
    certigniter.delete("c2");
    sync::run(Options::default()).await.unwrap();

    admin(app.get("/admin/archive"), &me)
        .await
        .assert_ok()
        .assert_see("Ada Lovelace")
        .assert_see("Grace Hopper")
        .assert_dont_see("Alan Turing");
    admin(app.get("/admin/archive?cause=deleted"), &me)
        .await
        .assert_see("Grace Hopper")
        .assert_dont_see("Ada Lovelace");
    admin(app.get("/admin/archive?q=c1"), &me)
        .await
        .assert_see("Ada Lovelace")
        .assert_dont_see("Grace Hopper");

    // Restoring asks Certigniter, which waits for an Owner.
    admin(app.post("/admin/archive/restorations"), &me)
        .form([("subject", "c2")])
        .await
        .assert_redirect_to("/admin/archive");
    assert!(
        http.sent()
            .iter()
            .any(|request| request.url().ends_with("/api/v1/certificate-restorations"))
    );

    // Emptying what was chosen: a code goes to the owners, and nothing is
    // deleted until it is typed in.
    let mail = mail::fake();
    admin(app.post("/admin/archive/codes"), &me)
        .form([("subjects[]", "c1")])
        .await
        .assert_redirect_to("/admin/archive");
    let sent = mail.sent::<Message>();
    assert_eq!(sent.len(), 2);
    let code = code_in(sent[0].text().unwrap());
    let pending = json!({ "admin": { "archive_code": { "subjects": ["c1"], "count": 1 } } });
    admin(app.get("/admin/archive"), &me)
        .with_session(pending.clone())
        .await
        .assert_see("Enter the code to empty the 1 chosen record");

    admin(app.post("/admin/archive/emptyings"), &me)
        .with_session(pending.clone())
        .form([("code", "000000")])
        .await
        .assert_invalid(&["code"]);
    admin(app.post("/admin/archive/emptyings"), &me)
        .with_session(pending.clone())
        .form([("code", "12")])
        .await
        .assert_invalid(&["code"]);
    assert_eq!(ArchivedRecord::query().count().await.unwrap(), 2);

    admin(app.post("/admin/archive/emptyings"), &me)
        .with_session(pending)
        .form([("code", code.as_str())])
        .await
        .assert_redirect_to("/admin/archive")
        .assert_session_missing("admin.archive_code");
    let left: Vec<String> = ArchivedRecord::query()
        .get()
        .await
        .unwrap()
        .into_iter()
        .map(|record| record.subject)
        .collect();
    assert_eq!(left, ["c2"], "only what the code was for");

    assert_archive_steps_recorded().await;
}

/// Each step of the archive test is in the activity log; the code that was
/// too short never reached the archive.
async fn assert_archive_steps_recorded() {
    let recorded: Vec<(String, serde_json::Value)> = AdminEvent::query()
        .order_by(AdminEvent::id)
        .get()
        .await
        .unwrap()
        .into_iter()
        .map(|event| (event.action, event.details))
        .collect();
    assert_eq!(
        recorded,
        [
            (
                "restoration.requested".to_owned(),
                json!({ "from": "archive", "outcome": "sent" })
            ),
            (
                "archive_code.requested".to_owned(),
                json!({ "certificates": ["c1"], "outcome": { "sent_to": 2 } })
            ),
            (
                "archive.emptying_refused".to_owned(),
                json!({ "certificates": ["c1"], "outcome": { "reason": "code" } })
            ),
            (
                "archive.emptied".to_owned(),
                json!({ "certificates": ["c1"], "outcome": { "removed": 1 } })
            ),
        ]
    );
}
