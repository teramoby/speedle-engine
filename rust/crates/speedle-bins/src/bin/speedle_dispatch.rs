fn main() -> std::process::ExitCode {
    speedle_bins::dispatch::dispatch(&std::env::args_os().skip(1).collect::<Vec<_>>()).into()
}
