use clap::Parser;

fn main() {
    exit_quietly_on_closed_pipe();
    let cli = boab::cli::Cli::parse();
    let code = boab::run(cli);
    std::process::exit(code);
}

/// `boab inventory list | head` closes stdout early, which makes `println!`
/// panic. Exit with the usual SIGPIPE status instead of a crash message.
fn exit_quietly_on_closed_pipe() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info
            .payload()
            .downcast_ref::<String>()
            .map_or("", String::as_str);
        if message.starts_with("failed printing to std") && message.contains("pipe") {
            std::process::exit(141);
        }
        default_hook(info);
    }));
}
