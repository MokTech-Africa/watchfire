//! Signing in to the admin panel and out of it. Both are in the activity
//! log, and so is every sign-in that fails.

use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::model::update;
use laravel::prelude::*;
use laravel::validation::invalid;
use serde_json::json;

use crate::activity;
use crate::models::Admin;

#[laravel::input]
#[validate(anyone)]
pub struct SignIn {
    #[transform(lowercase)]
    #[validate(required, email, max_length(255))]
    email: String,
    #[validate(required)]
    password: Password,
}

#[laravel::auth::page(login)]
pub async fn create(auth: Auth<Admin>) -> laravel::Result<Response> {
    if auth.check().await? {
        return Ok(Redirect::to("/admin").into_response());
    }
    Ok(super::page("admin.login", json!({})).await?.into_response())
}

pub async fn store(auth: Auth<Admin>, Valid(form): Valid<SignIn>) -> laravel::Result<Redirect> {
    let Some(mut admin) = auth.validate(&form.email, &form.password).await? else {
        let known = Admin::by_email(&form.email).await?;
        activity::record_failed_sign_in(&form.email, known.as_ref()).await?;
        invalid!(email => "That email address and password don't match an admin of this server.");
    };
    auth.login(&admin).await?;
    update!(admin {
        signed_in_at: Some(laravel::now())
    })
    .await?;

    activity::acting_as(&admin);
    activity::record("admin.signed_in", None, json!({})).await?;
    Ok(Redirect::to("/admin"))
}

pub async fn destroy(auth: Auth<Admin>) -> laravel::Result<Redirect> {
    activity::record("admin.signed_out", None, json!({})).await?;
    auth.logout().await?;
    Ok(Redirect::to("/admin/login").with("status", "You are signed out."))
}
