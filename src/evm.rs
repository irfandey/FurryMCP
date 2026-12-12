use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tiny_keccak::{Hasher, Keccak};
use url::Url;

pub const READ_ONLY_METHODS: &[&str] = &[
    "eth_blockNumber",
    "eth_call",
    "eth_chainId",
    "eth_estimateGas",
    "eth_feeHistory",
    "eth_getBalance",
    "eth_getBlockByHash",
    "eth_getBlockByNumber",
    "eth_getCode",
    "eth_getLogs",
    "eth_getProof",
    "eth_getStorageAt",
    "eth_getTransactionByHash",
    "eth_getTransactionCount",
    "eth_getTransactionReceipt",
    "eth_maxPriorityFeePerGas",
    "eth_syncing",
    "net_version",
    "web3_clientVersion",
];

const EIP1967_IMPLEMENTATION_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bec";
const EIP1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1967_BEACON_SLOT: &str =
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";

#[derive(Clone)]
pub struct RpcClient {
    http: Client,
    next_id: Arc<AtomicU64>,
    max_response_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct RpcResponse {
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Serialize)]
pub struct SlotInspection {
    pub slot: &'static str,
    pub raw_value: String,
    pub address: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ContractInspection {
    pub chain_id: Option<u64>,
    pub address: String,
    pub block: String,
    pub is_contract: bool,
    pub code_size_bytes: usize,
    pub balance_wei: String,
    pub eip1967_implementation: SlotInspection,
    pub eip1967_admin: SlotInspection,
    pub eip1967_beacon: SlotInspection,
    pub note: &'static str,
}

impl RpcClient {
    pub fn new(max_response_bytes: usize) -> Result<Self, String> {
        let http = Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .user_agent(concat!("furry-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| format!("failed to create HTTP client: {error}"))?;
        Ok(Self {
            http,
            next_id: Arc::new(AtomicU64::new(1)),
            max_response_bytes,
        })
    }

    pub async fn call(&self, rpc_url: &str, method: &str, params: Value) -> Result<Value, String> {
        validate_rpc_url(rpc_url)?;
        if !READ_ONLY_METHODS.contains(&method) {
            return Err(format!(
                "method '{method}' is not allowed; this server exposes read-only EVM methods only"
            ));
        }
        if !params.is_array() {
            return Err("JSON-RPC params must be an array".into());
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut response = self
            .http
            .post(rpc_url)
            .json(&request)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|error| format!("RPC request failed: {error}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "RPC endpoint returned HTTP {}",
                response.status().as_u16()
            ));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| format!("failed reading RPC response: {error}"))?
        {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(format!(
                    "RPC response exceeds the {} byte limit",
                    self.max_response_bytes
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let response: RpcResponse = serde_json::from_slice(&body)
            .map_err(|error| format!("RPC endpoint returned invalid JSON: {error}"))?;
        if let Some(error) = response.error {
            return Err(format!("RPC error {}: {}", error.code, error.message));
        }
        response
            .result
            .ok_or_else(|| "RPC response has no result".into())
    }

    pub async fn inspect_contract(
        &self,
        rpc_url: &str,
        address: &str,
        block: &str,
    ) -> Result<ContractInspection, String> {
        let address = normalize_address(address)?;
        validate_block(block)?;
        let (chain_id, code, balance, implementation, admin, beacon) = tokio::join!(
            self.call(rpc_url, "eth_chainId", json!([])),
            self.call(rpc_url, "eth_getCode", json!([address, block])),
            self.call(rpc_url, "eth_getBalance", json!([address, block])),
            self.call(
                rpc_url,
                "eth_getStorageAt",
                json!([address, EIP1967_IMPLEMENTATION_SLOT, block])
            ),
            self.call(
                rpc_url,
                "eth_getStorageAt",
                json!([address, EIP1967_ADMIN_SLOT, block])
            ),
            self.call(
                rpc_url,
                "eth_getStorageAt",
                json!([address, EIP1967_BEACON_SLOT, block])
            ),
        );
        let chain_id =
            hex_quantity(&chain_id?).and_then(|value| u64::from_str_radix(value, 16).ok());
        let code = as_hex_string(&code?)?.to_string();
        let code_size_bytes = code.trim_start_matches("0x").len() / 2;
        let balance_wei = as_hex_string(&balance?)?.to_string();
        let implementation = inspect_slot(
            EIP1967_IMPLEMENTATION_SLOT,
            as_hex_string(&implementation?)?,
        );
        let admin = inspect_slot(EIP1967_ADMIN_SLOT, as_hex_string(&admin?)?);
        let beacon = inspect_slot(EIP1967_BEACON_SLOT, as_hex_string(&beacon?)?);

        Ok(ContractInspection {
            chain_id,
            address,
            block: block.into(),
            is_contract: code_size_bytes > 0,
            code_size_bytes,
            balance_wei,
            eip1967_implementation: implementation,
            eip1967_admin: admin,
            eip1967_beacon: beacon,
            note: "EIP-1967 slots are heuristics. A non-empty implementation slot does not prove a proxy, and custom proxies may use different slots.",
        })
    }
}

#[derive(Debug, Serialize)]
pub struct SelectorResult {
    pub signature: String,
    pub function_selector: String,
    pub event_topic_or_full_hash: String,
}

#[derive(Debug, Serialize)]
pub struct Instruction {
    pub pc: usize,
    pub opcode: String,
    pub name: String,
    pub push_data: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Disassembly {
    pub byte_size: usize,
    pub instructions: Vec<Instruction>,
    pub truncated: bool,
    pub ends_with_incomplete_push: bool,
    pub push4_selectors: Vec<String>,
}

pub fn selector(signature: &str) -> Result<SelectorResult, String> {
    if signature.is_empty() || signature.len() > 1024 {
        return Err("signature length must be between 1 and 1024 bytes".into());
    }
    if signature.trim() != signature || signature.chars().any(char::is_whitespace) {
        return Err("use a canonical signature without whitespace".into());
    }
    let open = signature
        .find('(')
        .ok_or("signature must contain parameter parentheses")?;
    if !signature.ends_with(')') || open == 0 {
        return Err("invalid function or event signature".into());
    }
    let name = &signature[..open];
    let mut chars = name.chars();
    if !chars
        .next()
        .is_some_and(|character| character.is_ascii_alphabetic() || character == '_')
        || !chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return Err("signature name is not a valid Solidity identifier".into());
    }

    let mut hasher = Keccak::v256();
    hasher.update(signature.as_bytes());
    let mut hash = [0_u8; 32];
    hasher.finalize(&mut hash);
    Ok(SelectorResult {
        signature: signature.into(),
        function_selector: format!("0x{}", hex::encode(&hash[..4])),
        event_topic_or_full_hash: format!("0x{}", hex::encode(hash)),
    })
}

pub fn disassemble(bytecode: &str, max_instructions: usize) -> Result<Disassembly, String> {
    let cleaned = bytecode
        .strip_prefix("0x")
        .or_else(|| bytecode.strip_prefix("0X"))
        .unwrap_or(bytecode);
    if cleaned.is_empty()
        || !cleaned.len().is_multiple_of(2)
        || !cleaned.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(
            "bytecode must be non-empty, even-length hexadecimal with an optional 0x prefix".into(),
        );
    }
    let bytes = hex::decode(cleaned).map_err(|error| error.to_string())?;
    if bytes.len() > 100_000 {
        return Err("bytecode exceeds the 100000 byte limit".into());
    }

    let max_instructions = max_instructions.clamp(1, 10_000);
    let mut instructions = Vec::new();
    let mut selectors = Vec::new();
    let mut pc = 0_usize;
    let mut truncated = false;
    let mut ends_with_incomplete_push = false;

    while pc < bytes.len() {
        if instructions.len() >= max_instructions {
            truncated = true;
            break;
        }
        let opcode = bytes[pc];
        let (name, push_size) = opcode_info(opcode);
        let mut push_data = None;
        if push_size > 0 {
            let start = pc + 1;
            let end = start.saturating_add(push_size).min(bytes.len());
            let data = &bytes[start..end];
            let encoded = format!("0x{}", hex::encode(data));
            if push_size == 4 && data.len() == 4 && !selectors.contains(&encoded) {
                selectors.push(encoded.clone());
            }
            push_data = Some(encoded);
            if data.len() < push_size {
                ends_with_incomplete_push = true;
            }
        }
        instructions.push(Instruction {
            pc,
            opcode: format!("0x{opcode:02x}"),
            name,
            push_data,
        });
        pc = pc.saturating_add(1 + push_size);
        if ends_with_incomplete_push {
            break;
        }
    }

    Ok(Disassembly {
        byte_size: bytes.len(),
        instructions,
        truncated,
        ends_with_incomplete_push,
        push4_selectors: selectors,
    })
}

pub fn validate_rpc_url(rpc_url: &str) -> Result<(), String> {
    if rpc_url.len() > 2048 {
        return Err("RPC URL is too long".into());
    }
    let parsed = Url::parse(rpc_url).map_err(|error| format!("invalid RPC URL: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("RPC URL must use http or https and include a host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "RPC URL userinfo is not accepted; use a dedicated key in the path or query".into(),
        );
    }
    Ok(())
}

fn normalize_address(address: &str) -> Result<String, String> {
    let cleaned = address.strip_prefix("0x").unwrap_or(address);
    if cleaned.len() != 40 || !cleaned.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("address must contain exactly 20 bytes of hexadecimal data".into());
    }
    Ok(format!("0x{}", cleaned.to_ascii_lowercase()))
}

fn validate_block(block: &str) -> Result<(), String> {
    if matches!(
        block,
        "latest" | "earliest" | "pending" | "safe" | "finalized"
    ) {
        return Ok(());
    }
    let quantity = block.strip_prefix("0x").unwrap_or_default();
    if quantity.is_empty() || !quantity.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "block must be latest, earliest, pending, safe, finalized, or a hex quantity".into(),
        );
    }
    Ok(())
}

fn as_hex_string(value: &Value) -> Result<&str, String> {
    value
        .as_str()
        .filter(|value| value.starts_with("0x"))
        .ok_or_else(|| "RPC result was not a hex string".into())
}

fn hex_quantity(value: &Value) -> Option<&str> {
    value.as_str()?.strip_prefix("0x")
}

fn inspect_slot(slot: &'static str, raw_value: &str) -> SlotInspection {
    let normalized = raw_value.trim_start_matches("0x");
    let address = normalized
        .get(normalized.len().saturating_sub(40)..)
        .filter(|_| {
            normalized.len() == 64 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .filter(|address| address.bytes().any(|byte| byte != b'0'))
        .map(|address| format!("0x{}", address.to_ascii_lowercase()));
    SlotInspection {
        slot,
        raw_value: raw_value.into(),
        address,
    }
}

fn opcode_info(opcode: u8) -> (String, usize) {
    let name = match opcode {
        0x00 => "STOP",
        0x01 => "ADD",
        0x02 => "MUL",
        0x03 => "SUB",
        0x04 => "DIV",
        0x05 => "SDIV",
        0x06 => "MOD",
        0x07 => "SMOD",
        0x08 => "ADDMOD",
        0x09 => "MULMOD",
        0x0a => "EXP",
        0x0b => "SIGNEXTEND",
        0x10 => "LT",
        0x11 => "GT",
        0x12 => "SLT",
        0x13 => "SGT",
        0x14 => "EQ",
        0x15 => "ISZERO",
        0x16 => "AND",
        0x17 => "OR",
        0x18 => "XOR",
        0x19 => "NOT",
        0x1a => "BYTE",
        0x1b => "SHL",
        0x1c => "SHR",
        0x1d => "SAR",
        0x20 => "KECCAK256",
        0x30 => "ADDRESS",
        0x31 => "BALANCE",
        0x32 => "ORIGIN",
        0x33 => "CALLER",
        0x34 => "CALLVALUE",
        0x35 => "CALLDATALOAD",
        0x36 => "CALLDATASIZE",
        0x37 => "CALLDATACOPY",
        0x38 => "CODESIZE",
        0x39 => "CODECOPY",
        0x3a => "GASPRICE",
        0x3b => "EXTCODESIZE",
        0x3c => "EXTCODECOPY",
        0x3d => "RETURNDATASIZE",
        0x3e => "RETURNDATACOPY",
        0x3f => "EXTCODEHASH",
        0x40 => "BLOCKHASH",
        0x41 => "COINBASE",
        0x42 => "TIMESTAMP",
        0x43 => "NUMBER",
        0x44 => "PREVRANDAO",
        0x45 => "GASLIMIT",
        0x46 => "CHAINID",
        0x47 => "SELFBALANCE",
        0x48 => "BASEFEE",
        0x49 => "BLOBHASH",
        0x4a => "BLOBBASEFEE",
        0x50 => "POP",
        0x51 => "MLOAD",
        0x52 => "MSTORE",
        0x53 => "MSTORE8",
        0x54 => "SLOAD",
        0x55 => "SSTORE",
        0x56 => "JUMP",
        0x57 => "JUMPI",
        0x58 => "PC",
        0x59 => "MSIZE",
        0x5a => "GAS",
        0x5b => "JUMPDEST",
        0x5c => "TLOAD",
        0x5d => "TSTORE",
        0x5e => "MCOPY",
        0x5f => "PUSH0",
        0x80..=0x8f => return (format!("DUP{}", opcode - 0x7f), 0),
        0x90..=0x9f => return (format!("SWAP{}", opcode - 0x8f), 0),
        0x60..=0x7f => return (format!("PUSH{}", opcode - 0x5f), (opcode - 0x5f) as usize),
        0xa0 => "LOG0",
        0xa1 => "LOG1",
        0xa2 => "LOG2",
        0xa3 => "LOG3",
        0xa4 => "LOG4",
        0xf0 => "CREATE",
        0xf1 => "CALL",
        0xf2 => "CALLCODE",
        0xf3 => "RETURN",
        0xf4 => "DELEGATECALL",
        0xf5 => "CREATE2",
        0xfa => "STATICCALL",
        0xfd => "REVERT",
        0xfe => "INVALID",
        0xff => "SELFDESTRUCT",
        _ => "UNKNOWN",
    };
    (name.into(), 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_keccak_selectors() {
        let result = selector("transfer(address,uint256)").unwrap();
        assert_eq!(result.function_selector, "0xa9059cbb");
        let event = selector("Transfer(address,address,uint256)").unwrap();
        assert_eq!(
            event.event_topic_or_full_hash,
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        );
    }

    #[test]
    fn disassembles_push_and_call_opcodes() {
        let result = disassemble("0x5f63a9059cbbf100", 20).unwrap();
        assert_eq!(result.instructions[0].name, "PUSH0");
        assert_eq!(result.instructions[1].name, "PUSH4");
        assert_eq!(result.instructions[2].name, "CALL");
        assert_eq!(result.push4_selectors, vec!["0xa9059cbb"]);
    }

    #[test]
    fn rejects_write_rpc_methods_and_non_http_urls() {
        assert!(!READ_ONLY_METHODS.contains(&"eth_sendTransaction"));
        assert!(validate_rpc_url("file:///etc/passwd").is_err());
        assert!(validate_rpc_url("https://rpc.example.com/key").is_ok());
    }

    #[test]
    fn decodes_eip1967_slot_address() {
        let slot = inspect_slot(
            EIP1967_IMPLEMENTATION_SLOT,
            "0x0000000000000000000000001234567890123456789012345678901234567890",
        );
        assert_eq!(
            slot.address.as_deref(),
            Some("0x1234567890123456789012345678901234567890")
        );
    }
}
