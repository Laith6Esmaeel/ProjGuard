use anyhow::Result;

fn main() -> Result<()> {
    let code = projguard::run_cli_from_iter(std::env::args_os())?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}