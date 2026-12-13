//! The activity log: what each admin and each command did, and the hash
//! chain that shows when someone changed it.

mod support;

use app::models::{Admin, AdminEvent};
use app::sync::{self, Options};
use laravel::db;
use laravel::testing::prelude::*;
use serde_json::json;
use support::{ADMIN_PASSWORD, Certigniter, app};

async fn events() -> Vec<AdminEvent> {
    AdminEvent::query().order_by(AdminEvent::id).get().await.unwrap()
}

async fn actions() -> Vec<String> {
    events().await.into_iter().map(|event| event.action).collect()
}

#[laravel::test(app = app)]
async fn sign_ins_are_recorded_with_who_and_from_where(app: Application) {
    let me = support::admin().await;

    app.post("/admin/login")
        .form([("email", "mallory@acme.test"), ("password", "guessing")])
        .await
        .assert_invalid(&["email"]);
    app.post("/admin/login")
        .form([("email", "ada@acme.test"), ("password", "guessing again")])
        .await
        .assert_invalid(&["email"]);
    app.post("/admin/login")
        .header("user-agent", "Firefox")
        .form([("email", "ada@acme.test"), ("password", ADMIN_PASSWORD)])
        .await
        .assert_redirect_to("/admin");
    app.post("/admin/logout")
        .acting_as(&me)
        .await
        .assert_redirect_to("/admin/login");

    let events = events().await;
    let shown: Vec<_> = events
        .iter()
        .map(|event| {
            (
                event.action.as_str(),
                event.actor.as_str(),
                event.admin_id,
                event.details.clone(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            (
                "admin.sign_in_failed",
                "mallory@acme.test",
                None,
                json!({ "known": false })
            ),
            (
                "admin.sign_in_failed",
                "ada@acme.test",
                Some(me.id),
                json!({ "known": true })
            ),
            (
                "admin.signed_in",
                "Ada Registrar <ada@acme.test>",
                Some(me.id),
                json!({})
            ),
            (
                "admin.signed_out",
                "Ada Registrar <ada@acme.test>",
                Some(me.id),
                json!({})
            ),
        ]
    );
    assert!(events.iter().all(|event| event.ip.is_some()));
    assert_eq!(events[2].user_agent.as_deref(), Some("Firefox"));
}

#[laravel::test(app = app)]
async fn what_admins_change_in_the_panel_is_recorded(app: Application) {
    let me = support::admin().await;
    let certigniter = Certigniter::new();
    for id in ["c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10"] {
        certigniter.issue(id, &format!("Holder of {id}"));
    }
    let _http = certigniter.serve();

    app.post("/admin/syncs")
        .acting_as(&me)
        .await
        .assert_redirect_to("/admin");
    app.post("/admin/verifications")
        .acting_as(&me)
        .await
        .assert_redirect_to("/admin");
    for id in ["c01", "c02", "c03"] {
        certigniter.erase(id);
    }
    sync::run(Options::default()).await.unwrap();
    app.post("/admin/removal-rejections")
        .acting_as(&me)
        .form([("only", "c02")])
        .await
        .assert_redirect_to("/admin/held-removals");
    app.post("/admin/removal-acceptances")
        .acting_as(&me)
        .form([("only", "c03")])
        .await
        .assert_redirect_to("/admin/held-removals");
    app.post("/admin/settings")
        .acting_as(&me)
        .form([
            ("_method", "PUT"),
            ("title", "Registrar's backup"),
            ("logo", "mark"),
            ("navigation", "side"),
            ("pinned", "yes"),
            ("bar", "light"),
            ("mode", "light"),
            ("accent", ""),
            ("tone", "umber"),
            ("density", "comfortable"),
            ("per_page", "50"),
        ])
        .await
        .assert_redirect_to("/admin/settings");
    app.post("/admin/admins")
        .acting_as(&me)
        .form([
            ("name", "Alan Turing"),
            ("email", "alan@acme.test"),
            ("password", "a long enough password"),
            ("password_confirmation", "a long enough password"),
        ])
        .await
        .assert_redirect_to("/admin/admins");

    assert_eq!(
        actions().await,
        [
            "sync.requested",
            "verification.run",
            "removals.rejected",
            "removals.accepted",
            "settings.updated",
            "admin.created",
        ]
    );
    let events = events().await;
    assert!(events.iter().all(|event| event.admin_id == Some(me.id)));
    assert_eq!(events[2].details, json!({ "chosen": ["c02"], "rejected": 1 }));
    assert_eq!(events[4].details, json!({ "changed": ["title", "navigation"] }));
    assert_eq!(events[5].subject.as_deref(), Some("alan@acme.test"));

    app.get("/admin/activity").await.assert_redirect_to("/admin/login");
    app.get("/admin/activity")
        .acting_as(&me)
        .await
        .assert_ok()
        .assert_see("The log holds together: 6 events")
        .assert_see("Synced, taking a full copy: 0 changes, 0 removed, 0 held back")
        .assert_see("Verified the copy: 10 records checked, 0 problems")
        .assert_see("Rejected 1 held removal; they stay served")
        .assert_see("Changed the panel's settings: title, navigation")
        .assert_see("Added alan@acme.test as an admin");
    app.get("/admin/activity?kind=removals")
        .acting_as(&me)
        .await
        .assert_ok()
        .assert_see("Accepted 1 held removal")
        .assert_dont_see("Added alan@acme.test");

    let alan = Admin::by_email("alan@acme.test").await.unwrap().unwrap();
    app.get(format!("/admin/activity?admin={}", alan.public_id))
        .acting_as(&me)
        .await
        .assert_ok()
        .assert_see("No event fits that filter");
}

#[laravel::test(app = app)]
async fn a_changed_or_missing_event_breaks_the_log(app: Application) -> laravel::Result<()> {
    let me = support::admin().await;
    for _ in 0..3 {
        app.post("/admin/logout").acting_as(&me).await;
    }
    app.command("admin:activity --verify")
        .await
        .assert_successful()
        .assert_error_output_contains("The log holds together: 3 event(s)");

    let second = events().await[1].id;
    db::query!("UPDATE admin_events SET actor = 'Someone else' WHERE id = {second}")
        .update()
        .await?;
    app.get("/admin/activity")
        .acting_as(&me)
        .await
        .assert_ok()
        .assert_see(&format!("The log breaks at event {second}"))
        .assert_see("What it shows differs from what was written");
    app.command("admin:activity --verify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(&format!("The log breaks at event {second}"));

    db::query!("DELETE FROM admin_events WHERE id = {second}")
        .update()
        .await?;
    app.command("admin:activity --verify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("It doesn't follow the event before it")
        .assert_error_output_contains("The 1 event(s) before it hold together");
    Ok(())
}

#[laravel::test(app = app)]
async fn admins_are_managed_from_the_console_and_it_is_recorded(app: Application) {
    app.command("admin:list")
        .await
        .assert_successful()
        .assert_output_contains("No admins yet, so the panel is off");

    app.command("admin:create")
        .expects_question("What is the admin's name?", "Ada Registrar")
        .expects_question("What email address do they sign in with?", "Ada@Acme.test")
        .expects_password("Choose their password", "a long enough password")
        .await
        .assert_successful()
        .assert_error_output_contains("ada@acme.test can sign in at /admin.");
    app.command("admin:create --name Grace --email ada@acme.test")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("ada@acme.test is an admin already");
    app.get("/admin/login").await.assert_ok();

    app.command("admin:password ada@acme.test")
        .expects_password("Choose their new password", "another long password")
        .await
        .assert_successful();
    app.post("/admin/login")
        .form([("email", "ada@acme.test"), ("password", "another long password")])
        .await
        .assert_redirect_to("/admin");

    app.command("admin:list")
        .await
        .assert_output_contains("Ada Registrar <ada@acme.test>");
    app.command("admin:remove ada@acme.test")
        .await
        .assert_successful()
        .assert_error_output_contains("That was the last admin");
    app.get("/admin/login").await.assert_not_found();

    let events = events().await;
    let shown: Vec<_> = events
        .iter()
        .map(|event| {
            (
                event.action.as_str(),
                event.subject.as_deref(),
                event.actor.starts_with("console"),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("admin.created", Some("ada@acme.test"), true),
            ("admin.password_set", Some("ada@acme.test"), true),
            ("admin.signed_in", None, false),
            ("admin.removed", Some("ada@acme.test"), true),
        ]
    );
    app.command("admin:activity")
        .await
        .assert_successful()
        .assert_output_contains("admin.removed  ada@acme.test")
        .assert_error_output_contains("The log holds together: 4 event(s)");
}

#[laravel::test(app = app)]
async fn what_commands_change_is_recorded_but_the_scheduled_sync_is_not(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Ada Lovelace");
    let _http = certigniter.serve();

    app.command("backup:sync").await.assert_successful();
    assert_eq!(actions().await, [] as [std::string::String; 0]);

    app.command("backup:sync --repair").await.assert_successful();
    app.command("archive:restore c1").await.assert_exit_code(1);
    assert_eq!(actions().await, ["sync.requested", "restoration.requested"]);
    let events = events().await;
    assert_eq!(events[0].details["repair"], json!(true));
    assert_eq!(events[1].subject.as_deref(), Some("c1"));
    assert_eq!(events[1].details["outcome"], json!("not_archived"));
    assert!(
        events
            .iter()
            .all(|event| event.actor.starts_with("console") && event.ip.is_none())
    );
}
