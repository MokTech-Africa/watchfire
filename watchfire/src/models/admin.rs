use laravel::auth::{Authenticatable, RememberToken};
use laravel::hash::PasswordHash;
use laravel::model::model;
use laravel::time::Timestamp;
use serde_json::Value;

/// Someone who may use the admin panel, made with `admin:create` or by
/// another admin. All admins may do the same things.
#[model]
#[derive(Authenticatable)]
pub struct Admin {
    pub id: i64,
    /// How the panel's addresses name this admin.
    pub public_id: String,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub signed_in_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Admin {
    pub async fn by_email(email: &str) -> laravel::Result<Option<Self>> {
        Self::query()
            .filter(Self::email.eq(email.trim().to_lowercase()))
            .first()
            .await
    }

    pub async fn by_public_id(public_id: &str) -> laravel::Result<Option<Self>> {
        Self::query().filter(Self::public_id.eq(public_id)).first().await
    }

    /// The admin as the activity log names them.
    #[must_use]
    pub fn named(&self) -> String {
        format!("{} <{}>", self.name, self.email)
    }
}

/// Something done in the admin panel or with a command that changes what
/// this server holds. Written once and never changed: see
/// [`crate::activity`].
#[model]
pub struct AdminEvent {
    pub id: i64,
    /// The admin who did it. Kept when their account is removed, as the
    /// event's hash covers it.
    pub admin_id: Option<i64>,
    /// Who did it, as they were named then: an admin, `console (user)`, or
    /// the email address a failed sign-in gave.
    pub actor: String,
    pub action: String,
    pub subject: Option<String>,
    pub details: Value,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub occurred_at: Timestamp,
    /// The event as its hash covers it, as JSON.
    pub entry: String,
    /// The hash of the event before, or sixty-four zeros for the first.
    pub previous: String,
    pub hash: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
