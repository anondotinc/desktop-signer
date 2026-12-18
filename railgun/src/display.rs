//! Local review metadata pinned by chain and contract.
//! Never trust a remote label.

/// Display labels only. Always include the numeric ID as well.
pub fn network(chain: u64) -> &'static str {
    match chain {
        1 => "Ethereum",
        10 => "Optimism",
        56 => "BNB Chain",
        137 => "Polygon",
        8453 => "Base",
        42161 => "Arbitrum",
        11155111 => "Sepolia",
        _ => "Unrecognized network",
    }
}

/// Look up a locally pinned label and precision by chain ID and full address.
/// Callers must validate any required EIP-55 checksum before lookup.
pub fn metadata(chain: u64, address: &str) -> Option<(&'static str, usize)> {
    if address.len() != 42 || !address.starts_with("0x") {
        return None;
    }
    match (chain, address.to_ascii_lowercase().as_str()) {
        (1, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48") => Some(("USDC", 6)),
        (10, "0x0b2c639c533813f4aa9d7837caf62653d097ff85") => Some(("USDC", 6)),
        (137, "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359") => Some(("USDC", 6)),
        (8453, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913") => Some(("USDC", 6)),
        (42161, "0xaf88d065e77c8cc2239327c5edb3a432268e5831") => Some(("USDC", 6)),
        (56, "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d") => Some(("USDC.e", 18)),
        (137, "0x2791bca1f2de4661ed88a30c99a7a9449aa84174") => Some(("USDC.e", 6)),
        (42161, "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8") => Some(("USDC.e", 6)),
        (1, "0xe76c6c83af64e4c60245d8c7de953df673a7a33d") => Some(("RAIL", 18)),
        (56, "0xe9e7cea3dedca5984780bafc599bd69add087d56") => Some(("BUSD", 18)),
        (8453, "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf") => Some(("cbBTC", 8)),
        (8453, "0x0555e30da8f98308edb960aa94c0db47230d2b9c") => Some(("WBTC", 8)),
        (1, "0xdac17f958d2ee523a2206206994597c13d831ec7") => Some(("USDT0", 6)),
        (10, "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58") => Some(("USDT0", 6)),
        (56, "0x55d398326f99059ff775485246999027b3197955") => Some(("USDT0", 18)),
        (137, "0xc2132d05d31c914a87c6611c10748aeb04b58e8f") => Some(("USDT0", 6)),
        (8453, "0xfde4c96c8593536e31f229ea8f37b2ada2699bb2") => Some(("USDT0", 6)),
        (42161, "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9") => Some(("USDT0", 6)),
        (1, "0x6b175474e89094c44da98b954eedeac495271d0f") => Some(("DAI", 18)),
        (10, "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1") => Some(("DAI", 18)),
        (56, "0x1af3f329e8be154074d8769d1ffa4ee058b1dbc3") => Some(("DAI", 18)),
        (137, "0x8f3cf7ad23cd3cadbd9735aff958023239c6a063") => Some(("DAI", 18)),
        (8453, "0x50c5725949a6f0c72e6c4a641f24049a917db0cb") => Some(("DAI", 18)),
        (42161, "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1") => Some(("DAI", 18)),
        (1, "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2") => Some(("WETH", 18)),
        (10, "0x4200000000000000000000000000000000000006") => Some(("WETH", 18)),
        (137, "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270") => Some(("WPOL", 18)),
        (137, "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619") => Some(("WETH", 18)),
        (8453, "0x4200000000000000000000000000000000000006") => Some(("WETH", 18)),
        (42161, "0x82af49447d8a07e3bd95bd0d56f35241523fbab1") => Some(("WETH", 18)),
        (56, "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c") => Some(("WBNB", 18)),
        (11155111, "0xfff9976782d46cc05630d1f6ebab18b2324d6b14") => Some(("WETH", 18)),
        _ => None,
    }
}

/// Exact fixed-point formatting, including amounts that exceed f64 precision.
pub fn quantity(value: u128, metadata: Option<(&str, usize)>) -> String {
    let raw = match value {
        1 => "1 base unit".to_owned(),
        _ => format!("{value} base units"),
    };
    let Some((symbol, precision)) = metadata else {
        return raw;
    };
    let mut digits = format!("{value:0width$}", width = precision + 1);
    digits.insert(digits.len() - precision, '.');
    let decimal = digits.trim_end_matches('0').trim_end_matches('.');
    format!("{decimal} {symbol}")
}

/// Full EIP-55 display form, computed from the actual address bytes.
pub fn checksum(bytes: &[u8; 20]) -> String {
    use sha3::{Digest, Keccak256};
    let hex = hex::encode(bytes);
    let hash = Keccak256::digest(hex.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in hex.chars().enumerate() {
        let mask = if i % 2 == 0 { 0x80 } else { 0x08 };
        out.push(if hash[i / 2] & mask != 0 {
            c.to_ascii_uppercase()
        } else {
            c
        });
    }
    out
}

#[derive(Clone, Copy)]
pub enum AccountRole {
    Gas,
    Stealth,
}

/// Built only after local decoding. Clients receive a shared reference to the
/// review, never the ability to replace a field in a pending approval.
#[derive(Default, Clone)]
pub struct Section {
    pub title: &'static str,
    pub amount: Option<String>,
    pub asset: Option<&'static str>,
    pub account_role: Option<AccountRole>,
    /// Additional prominent credit for a single-asset swap. All legs and
    /// contracts still appear in the full review below.
    pub receive: Option<(&'static str, String)>,
    pub rows: Vec<(&'static str, String)>,
    /// A locally chosen acknowledgement required in addition to the fingerprint.
    pub caution: Option<&'static str>,
    pub notices: Vec<&'static str>,
    pub details: Vec<(&'static str, String)>,
}

impl Section {
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![match &self.amount {
            Some(amount) => format!("{} {amount}", self.title),
            None => self.title.into(),
        }];
        lines.extend(
            self.rows
                .iter()
                .chain(&self.details)
                .map(|(k, v)| format!("{k} {v}")),
        );
        lines.extend(self.notices.iter().map(|s| s.to_string()));
        lines.extend(self.caution.map(str::to_owned));
        lines
    }
}

/// Accept canonical mixed-case input or unchecksummed hex.
pub fn valid_case(s: &str, bytes: &[u8; 20]) -> bool {
    let Some(body) = s.strip_prefix("0x") else {
        return false;
    };
    let canonical = checksum(bytes);
    s.eq_ignore_ascii_case(&canonical)
        && (s == canonical
            || body == body.to_ascii_lowercase()
            || body == body.to_ascii_uppercase())
}
