use laravel::prelude::*;
use serde_json::json;

use crate::activity;
use crate::verify;

/// Re-checks every record, as `backup:verify` does, and shows the report
/// on the overview.
pub async fn store() -> laravel::Result<Redirect> {
    let report = verify::run(None).await?;
    activity::record(
        "verification.run",
        None,
        json!({ "checked": report.checked, "problems": report.problems.len() }),
    )
    .await?;
    Ok(Redirect::to("/admin").with(
        "verification",
        json!({
            "checked": report.checked,
            "problems": report.problems,
            "ok": report.problems.is_empty(),
        }),
    ))
}
