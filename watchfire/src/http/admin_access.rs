//! Who may use the admin panel: the admins made with `admin:create` or by
//! another admin, each signed in with their own email address and password.
//! Until the first is made the panel is off and answers 404, so a server
//! nobody set up shows no sign-in page to guess at.

use laravel::auth::Auth;
use laravel::http::{Next, middleware};
use laravel::prelude::*;

use crate::activity;
use crate::models::Admin;

/// Whether anyone may sign in.
pub async fn is_on() -> laravel::Result<bool> {
    Ok(Admin::query().count().await? > 0)
}

/// The panel's pages need the panel on; all but signing in need an admin.
#[middleware]
pub async fn require_admin(auth: Auth<Admin>, request: Request, next: Next) -> laravel::Result<Response> {
    if !is_on().await? {
        laravel::abort!(404);
    }
    let Some(admin) = auth.user().await? else {
        return Ok(Redirect::to("/admin/login").into_response());
    };
    activity::from(&request);
    activity::acting_as(&admin);
    Ok(next
        .run(request)
        .await
        .with_header("cache-control", "no-store")
        .with_header("x-robots-tag", "noindex, nofollow"))
}

/// Signing in needs the panel on, and no more.
#[middleware]
pub async fn require_panel(request: Request, next: Next) -> laravel::Result<Response> {
    if !is_on().await? {
        laravel::abort!(404);
    }
    activity::from(&request);
    Ok(next.run(request).await.with_header("x-robots-tag", "noindex, nofollow"))
}
