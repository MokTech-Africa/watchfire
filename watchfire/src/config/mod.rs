use laravel::config::Section;

/// How this backup reaches Certigniter and how careful it is about
/// removals.
#[derive(Debug, Clone, Section)]
pub struct Backup {
    /// Certigniter's address, such as `https://certigniter.com`.
    #[env("WATCHFIRE_CERTIGNITER_URL", default = "https://certigniter.com")]
    pub certigniter_url: String,
    /// An API key with only the `backups` scope.
    #[env("WATCHFIRE_API_KEY")]
    pub api_key: Option<String>,
    /// This backup's public id at Certigniter, for reporting its position.
    /// Left unset, the server makes its backup at Certigniter on its first
    /// sync, named by `WATCHFIRE_NAME`, and keeps the id.
    #[env("WATCHFIRE_ID")]
    pub id: Option<String>,
    /// What the dashboard calls this server, when it makes its own backup.
    #[env("WATCHFIRE_NAME", default = "Watchfire")]
    pub name: String,
    /// Named in the line every page carries.
    #[env("WATCHFIRE_ORGANIZATION", default = "the organization")]
    pub organization: String,
    /// The percentage of certificates one sync may remove before the rest are held back.
    #[env("WATCHFIRE_REMOVAL_PERCENT", default = 2)]
    pub removal_percent: u64,
    /// The most certificates one sync may remove before the rest are held back.
    #[env("WATCHFIRE_REMOVAL_LIMIT", default = 100)]
    pub removal_limit: u64,
    /// Seconds between looks at an export that is still being built.
    #[env("WATCHFIRE_EXPORT_POLL_SECONDS", default = 5)]
    pub export_poll_seconds: u64,
    /// Who the code that empties the archive is emailed to, comma separated.
    #[env("WATCHFIRE_ARCHIVE_OWNERS")]
    pub archive_owners: Option<String>,
    /// The signing secret (`whsec_…`) of the webhook endpoint made for this
    /// server at Certigniter. Without it, webhooks aren't taken and the
    /// schedule's sync every minute is all there is.
    #[env("WATCHFIRE_WEBHOOK_SECRET")]
    pub webhook_secret: Option<String>,
    /// The XRP Ledger server anchors are checked against (JSON-RPC). Left
    /// unset, the public one for the anchor's network.
    #[env("WATCHFIRE_XRPL_URL")]
    pub xrpl_url: Option<String>,
    /// Who is emailed when something needs attention, comma separated.
    #[env("WATCHFIRE_ALERT_EMAILS")]
    pub alert_emails: Option<String>,
    /// An address that gets each alert as JSON, such as a chat or paging hook.
    #[env("WATCHFIRE_ALERT_WEBHOOK_URL")]
    pub alert_webhook_url: Option<String>,
    /// This server's own address on the standby hostname, such as
    /// `https://backup.credentials.example.com`, named in alerts and walked
    /// by `backup:drill`.
    #[env("WATCHFIRE_STANDBY_URL")]
    pub standby_url: Option<String>,
    /// The load balancers or reverse proxies in front of this server, as IP
    /// addresses or networks, comma separated (`10.0.0.0/8`), or `*` for
    /// whichever one calls it. Their `X-Forwarded-*` headers are believed;
    /// nobody else's are. Without it every visitor behind a proxy counts as
    /// one address: the rate limits and the activity log see only the proxy.
    #[env("WATCHFIRE_TRUSTED_PROXIES")]
    pub trusted_proxies: Option<String>,
}
