//! Runs what customers want to run: installers, updates, Git, and their
//! Node.js and Python apps. Always as the customer's own user.
//!
//! Without an argument it is the service, a system user that may only change to
//! another user and end processes. It starts itself again as a customer:
//! `work` does one job, `app` keeps one app running. With `terminals` it is the
//! other service, for shells in the browser: see `terminal`.

mod app;
mod forward;
mod git;
mod history;
mod keyring;
mod libraries;
mod limits;
mod runner;
mod runtimes;
mod terminal;
mod users;
mod webapp;
mod wordpress;
mod work;

fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        None => runner::serve(),
        Some("work") => {
            work::main();
            Ok(())
        }
        Some("app") => {
            app::main();
            Ok(())
        }
        Some("terminals") => terminal::serve(),
        Some("terminal") => {
            terminal::main();
            Ok(())
        }
        Some("shell") => terminal::shell(),
        Some(_) => anyhow::bail!("this program is started by the system and has no commands"),
    }
}
