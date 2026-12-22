use crate::server::Server;
use speedle_runtime::flags::Parameters;
use std::ffi::OsString;

pub use speedle_svcs::{start_ads_server, start_ads_server_with_options};
pub const SERVER: Server = Server::Ads;

pub fn parse_args<I, T>(argv: I) -> anyhow::Result<Parameters>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    SERVER.parse_with_env(argv, |name| std::env::var(name).ok())
}
