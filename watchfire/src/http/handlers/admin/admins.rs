//! Who may use the admin panel: adding an admin and removing one. Every
//! admin may do both; nobody may remove themselves, so the panel always
//! keeps one.

use laravel::auth::Authenticated;
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::view::View;
use serde_json::json;

use super::{back, page, time};
use crate::admins;
use crate::models::Admin;

const PATH: &str = "/admin/admins";

pub async fn index(me: Authenticated<Admin>) -> laravel::Result<View> {
    let admins = Admin::query().order_by(Admin::name).get().await?;
    page(
        "admin.admins",
        json!({
            "admins": admins.iter().map(|admin| json!({
                "id": admin.public_id,
                "name": admin.name,
                "email": admin.email,
                "signed_in_at": admin.signed_in_at.map(time),
                "added_at": time(admin.created_at),
                "me": admin.id == me.id,
            })).collect::<Vec<_>>(),
            "me": { "name": me.name, "email": me.email },
        }),
    )
    .await
}

#[laravel::input]
#[validate(anyone, form = "new_admin")]
pub struct NewAdmin {
    #[validate(required, max_length(100))]
    name: String,
    #[transform(lowercase)]
    #[validate(required, email, max_length(255), unique(Admin::email))]
    email: String,
    #[validate(required, password, confirmed)]
    password: Password,
}

pub async fn store(Valid(form): Valid<NewAdmin>) -> laravel::Result<Redirect> {
    let admin = admins::add(&form.name, &form.email, form.password.as_str()).await?;
    Ok(back(
        PATH,
        "success",
        format!(
            "{} can sign in now. Give them their password in person or by another channel than this one.",
            admin.email
        ),
    ))
}

pub async fn destroy(me: Authenticated<Admin>, Params((admin,)): Params<(String,)>) -> laravel::Result<Redirect> {
    let Some(admin) = Admin::by_public_id(&admin).await? else {
        laravel::abort!(404);
    };
    if admin.id == me.id {
        return Ok(back(
            PATH,
            "error",
            "You can't remove yourself. Ask another admin, or run `admin:remove` on the server.",
        ));
    }
    let email = admin.email.clone();
    admins::remove(admin).await?;
    Ok(back(PATH, "success", format!("{email} can no longer sign in.")))
}
