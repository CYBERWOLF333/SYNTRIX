use clap::Parser;
use std::process::ExitCode;
use syntrix::cli::Cli;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    syntrix::logging::init(cli.verbose, cli.log_format);
    match syntrix::app::run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}
