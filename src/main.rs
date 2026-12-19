use clap::Parser;
use ssh_ca_server::{CliArgs, run_server};

#[tokio::main]
async fn main() {
    #[cfg(feature = "test_auth")]
    panic!("`test_auth` must never be enabled in the main binary — it logs plaintext passwords");

    #[allow(unreachable_code)]
    run_server(CliArgs::parse()).await;
}
