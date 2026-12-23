//! `pqverify-console` binary entry point.

use pqverify_console::cli::{self, Command};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match cli::parse(args) {
        Ok(Command::Help) => {
            println!("{}", cli::help_text());
        }
        Ok(Command::Run(options)) => {
            let code = cli::run(options);
            std::process::exit(code);
        }
        Err(message) => {
            eprintln!("pqverify-console: {message}");
            eprintln!();
            eprintln!("{}", cli::help_text());
            std::process::exit(2);
        }
    }
}
