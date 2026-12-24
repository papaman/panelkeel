//! `uapi`: calls UAPI functions from the command line.

fn main() -> anyhow::Result<()> {
    panelkeel_cli::customer::main(false)
}
