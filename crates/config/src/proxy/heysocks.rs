use indexmap::IndexMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeySocksXhttpOpts {
    pub server: String,
    pub port: u16,
    pub password: String,
    /// `""` when absent; the proxy crate defaults it.
    pub cipher: String,
    pub udp_over_tcp: bool,
    pub udp_over_tcp_version: u8,
    pub padding_len: String,
    pub fake_net: IndexMap<String, String>,
    pub e: bool,
    pub h: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OneSocksOpts {
    pub server: String,
    pub port: u16,
    pub password: String,
    /// `""` when absent; the proxy crate defaults it.
    pub cipher: String,
    pub udp_over_tcp: bool,
    /// Kept as read, so the proxy crate can refuse a value that does not fit a byte.
    pub udp_over_tcp_version: u32,
    pub padding_len: String,
    pub e: bool,
}
