mod admin;
mod archive;
mod backup;

use laravel::schedule::{self, Schedule};

#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.command("backup:sync").every_minute().without_overlapping();
    schedule
        .command("backup:alerts")
        .every_five_minutes()
        .without_overlapping();
    schedule.command("backup:verify").daily().without_overlapping();
}
