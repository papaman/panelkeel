//! `cpapi2`: calls functions of the older API 2 from the command line.

fn main() -> anyhow::Result<()> {
    panelkeel_cli::customer::main(true)
}
