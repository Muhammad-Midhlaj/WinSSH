//! `wrap-client`: the WRAP agent client as a command (see the crate README for every command, the
//! JSON shapes and the exit codes).

mod cli;

fn main() {
    let code = cli::main();
    std::process::exit(code);
}
