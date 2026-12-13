use laravel::console::{Console, command};

use crate::activity;
use crate::admins::{self, long_enough};
use crate::models::{Admin, AdminEvent};

/// Add an admin to the admin panel. The first one turns the panel on.
#[command("admin:create")]
pub async fn create(
    /// Their name, as the activity log shows it.
    #[arg(long)]
    name: Option<String>,
    /// The email address they sign in with.
    #[arg(long)]
    email: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let name = match name {
        Some(name) => name,
        None => console.ask("What is the admin's name?").required(true).await?,
    };
    let email = match email {
        Some(email) => email,
        None => {
            console
                .ask("What email address do they sign in with?")
                .required(true)
                .await?
        }
    };
    let email = email.trim().to_lowercase();
    if !email.contains('@') || name.trim().is_empty() {
        console.error("Give a name and an email address.");
        return Ok(1);
    }
    if Admin::by_email(&email).await?.is_some() {
        console.error(format!(
            "{email} is an admin already. To set their password, run `admin:password {email}`."
        ));
        return Ok(1);
    }
    let password = console
        .password("Choose their password")
        .required(true)
        .validate(|password: &String| long_enough(password))
        .await?;

    admins::add(&name, &email, &password).await?;
    console.success(format!("{email} can sign in at /admin."));
    Ok(0)
}

/// List who may use the admin panel.
#[command("admin:list")]
pub async fn list(console: &mut Console) -> laravel::Result<()> {
    let admins = Admin::query().order_by(Admin::id).get().await?;
    if admins.is_empty() {
        console.line("No admins yet, so the panel is off. Run `admin:create` to add one.");
    }
    for admin in admins {
        console.line(format!(
            "{}  last signed in {}",
            admin.named(),
            admin
                .signed_in_at
                .map_or_else(|| "never".to_owned(), |at| at.to_string())
        ));
    }
    Ok(())
}

/// Remove an admin. Removing the last turns the panel off.
#[command("admin:remove")]
pub async fn remove(
    /// The email address they sign in with.
    email: String,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(admin) = Admin::by_email(&email).await? else {
        console.error(format!("{email} is not an admin."));
        return Ok(1);
    };
    admins::remove(admin).await?;
    if Admin::query().count().await? == 0 {
        console.warn("That was the last admin: the panel is off until `admin:create` adds one.");
    }
    console.success(format!("{email} can no longer sign in."));
    Ok(0)
}

/// Set an admin's password, for one who is locked out.
#[command("admin:password")]
pub async fn password(
    /// The email address they sign in with.
    email: String,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(admin) = Admin::by_email(&email).await? else {
        console.error(format!("{email} is not an admin."));
        return Ok(1);
    };
    let password = console
        .password("Choose their new password")
        .required(true)
        .validate(|password: &String| long_enough(password))
        .await?;
    admins::set_password(admin, &password).await?;
    console.success(format!(
        "{email}'s password is set, and they are signed out everywhere."
    ));
    Ok(0)
}

/// Show the admin activity log, newest first, and check that it holds together.
#[command("admin:activity")]
pub async fn activity_log(
    /// How many events to show.
    #[arg(long, default_value_t = 50)]
    limit: u64,
    /// Only check the log, and print the hash to keep somewhere else.
    #[arg(long)]
    verify: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    if !verify {
        let events = AdminEvent::query()
            .order_by(AdminEvent::id.desc())
            .limit(limit)
            .get()
            .await?;
        if events.is_empty() {
            console.line("Nothing has been done yet.");
        }
        for event in events {
            console.line(format!(
                "{}  {}  {}{}{}",
                event.occurred_at,
                event.actor,
                event.action,
                event.subject.map_or_else(String::new, |subject| format!("  {subject}")),
                event.ip.map_or_else(String::new, |ip| format!("  from {ip}")),
            ));
        }
    }

    let standing = activity::check().await?;
    match standing.broken {
        None => {
            console.success(format!(
                "The log holds together: {} event(s). The last hash is {}.",
                standing.events, standing.last_hash
            ));
            Ok(0)
        }
        Some(broken) => {
            console.error(format!(
                "The log breaks at event {}: {} The {} event(s) before it hold together.",
                broken.event, broken.reason, standing.events
            ));
            Ok(1)
        }
    }
}
