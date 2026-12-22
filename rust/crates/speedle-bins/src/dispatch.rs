//! Scratch-image dispatcher. Never perform PATH lookup or invoke a shell.
use std::{
    ffi::OsString,
    io::{self, Write},
    process::Command,
};

pub const COMMANDS: [&str; 3] = ["speedle-pms", "speedle-ads", "spctl"];

pub fn run(
    args: &[OsString],
    mut stdout: impl Write,
    mut stderr: impl Write,
    exec: impl FnOnce(&str, &[OsString]) -> io::Result<()>,
) -> u8 {
    let Some(name) = args.first() else {
        let _ = writeln!(stdout, "{}", COMMANDS.join("\n"));
        return 0;
    };
    let Some(known) = COMMANDS.into_iter().find(|n| name == *n) else {
        let _ = writeln!(
            stderr,
            "unknown command: {}\n{}",
            name.to_string_lossy(),
            COMMANDS.join("\n")
        );
        return 2;
    };
    let path = format!("/{known}");
    if let Err(e) = exec(&path, args) {
        let _ = writeln!(stderr, "exec {path}: {e}");
        return 127;
    }
    0
}

pub fn dispatch(args: &[OsString]) -> u8 {
    run(args, io::stdout(), io::stderr(), |path, args| {
        let mut cmd = Command::new(path);
        cmd.args(&args[1..]);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            Err(cmd.arg0(&args[0]).exec())
        }
        #[cfg(not(unix))]
        std::process::exit(cmd.status()?.code().unwrap_or(127))
    })
}
