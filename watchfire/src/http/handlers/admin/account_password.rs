//! A signed-in admin changing their own password. Their other sessions end.

use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::prelude::*;
use serde_json::json;

use super::back;
use crate::activity;
use crate::models::Admin;

#[laravel::input]
#[validate(authenticated, form = "password")]
pub struct NewPassword {
    #[validate(required, current_password)]
    current_password: Password,
    #[validate(required, password, confirmed)]
    password: Password,
}

pub async fn update(auth: Auth<Admin>, Valid(form): Valid<NewPassword>) -> laravel::Result<Redirect> {
    auth.update_password(&form.password).await?;
    activity::record("admin.password_changed", None, json!({})).await?;
    Ok(back(
        "/admin/admins",
        "success",
        "Your password is changed, and you are signed out everywhere else.",
    ))
}
