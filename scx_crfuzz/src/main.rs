//! scx_crfuzz: `--help` has the commands, the README the rest.

mod campaign;
mod cli;
mod run;
mod targets {
    pub mod containerd;
}

fn main() {
    std::process::exit(cli::main(std::env::args_os().skip(1).collect()));
}
