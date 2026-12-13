//! Adding and removing admins, and setting their passwords, from the panel
//! or a command. Each is in the activity log.

use laravel::model::{create, update};
use serde_json::json;

use crate::activity;
use crate::models::Admin;

/// The shortest password an admin may have.
pub const MIN_PASSWORD: usize = 12;

pub async fn add(name: &str, email: &str, password: &str) -> laravel::Result<Admin> {
    let email = email.trim().to_lowercase();
    let admin = create!(Admin {
        public_id: laravel::str::ulid().to_string(),
        name: name.trim(),
        email: &email,
        password,
    })
    .await?;
    activity::record("admin.created", Some(&admin.email), json!({ "name": admin.name })).await?;
    Ok(admin)
}

/// Removes `admin`. Their sessions end, as there is no account to find,
/// and the events they recorded keep their name.
pub async fn remove(admin: Admin) -> laravel::Result<()> {
    let (email, name) = (admin.email.clone(), admin.name.clone());
    admin.delete().await?;
    activity::record("admin.removed", Some(&email), json!({ "name": name })).await
}

/// Sets another admin's password, as `admin:password` does for one locked
/// out. Their other sessions end, as the password they signed in with is
/// no longer theirs.
pub async fn set_password(mut admin: Admin, password: &str) -> laravel::Result<()> {
    update!(admin { password }).await?;
    activity::record("admin.password_set", Some(&admin.email), json!({})).await
}

/// Whether `password` is long enough, as a prompt's check wants it.
pub fn long_enough(password: &str) -> Result<(), String> {
    if password.chars().count() >= MIN_PASSWORD {
        Ok(())
    } else {
        Err(format!("Use at least {MIN_PASSWORD} characters."))
    }
}
