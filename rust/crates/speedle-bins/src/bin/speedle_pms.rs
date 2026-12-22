#[tokio::main]
async fn main() -> anyhow::Result<std::process::ExitCode> {
    speedle_bins::pms::SERVER.run(std::env::args_os()).await
}
