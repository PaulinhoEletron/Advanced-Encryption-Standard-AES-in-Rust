use std::{
    env,
    io::{self, Write},
    process,
};

use aes_api::{Aes128, Aes192, Aes256, Block};

const AES128_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f";
const AES192_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f1011121314151617";
const AES256_KEY_HEX: &str =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn main() {
    match parse_args() {
        Ok(Some(config)) => run_demo(config),
        Ok(None) => run_demo(read_interactive_config()),
        Err(message) => {
            eprintln!("{message}");
            print_usage();
            process::exit(2);
        }
    }
}

#[derive(Clone, Debug)]
struct DemoConfig {
    key_size: KeySize,
    text: String,
}

#[derive(Clone, Copy, Debug)]
enum KeySize {
    Bits128,
    Bits192,
    Bits256,
}

impl KeySize {
    fn label(self) -> &'static str {
        match self {
            Self::Bits128 => "AES-128",
            Self::Bits192 => "AES-192",
            Self::Bits256 => "AES-256",
        }
    }
}

fn parse_args() -> Result<Option<DemoConfig>, String> {
    let mut args = env::args().skip(1);
    let mut key_size = None;
    let mut text = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print_usage();
                process::exit(0);
            }
            "--size" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing value after --size".to_string())?;
                key_size = Some(parse_key_size(&value)?);
            }
            "--text" => {
                let value = args.collect::<Vec<_>>().join(" ");
                if value.is_empty() {
                    return Err("missing plaintext after --text".to_string());
                }
                text = Some(value);
                break;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    match (key_size, text) {
        (None, None) => Ok(None),
        (Some(key_size), Some(text)) => Ok(Some(DemoConfig { key_size, text })),
        (None, Some(_)) => Err("missing --size 128|192|256".to_string()),
        (Some(_), None) => Err("missing --text \"...\"".to_string()),
    }
}

fn read_interactive_config() -> DemoConfig {
    println!("Client demo using aes_api as an external dependency");
    println!("Choose a key size and enter up to 16 bytes of plaintext.");
    println!("Shorter input is padded with zero bytes before encryption.");

    let key_size = loop {
        let answer = prompt("key size [128/192/256]> ")
            .unwrap_or_else(|error| exit_with_message(&format!("failed to read key size: {error}")));
        match parse_key_size(answer.trim()) {
            Ok(key_size) => break key_size,
            Err(message) => eprintln!("{message}"),
        }
    };

    let text = prompt("plaintext> ")
        .unwrap_or_else(|error| exit_with_message(&format!("failed to read plaintext: {error}")));
    let text = text.trim_end_matches(['\r', '\n']).to_owned();

    DemoConfig { key_size, text }
}

fn run_demo(config: DemoConfig) {
    let (plaintext, original_len) =
        text_to_block(&config.text).unwrap_or_else(|message| exit_with_message(&message));
    let demo = execute_demo(config.key_size, plaintext);

    println!("aes size      : {}", config.key_size.label());
    println!("key           : {}", demo.key_hex);
    println!("plaintext text: {}", bytes_to_text(&plaintext, original_len));
    println!("plaintext hex : {}", to_hex(&plaintext));
    println!("ciphertext hex: {}", to_hex(&demo.ciphertext));
    println!(
        "decrypted text: {}",
        bytes_to_text(&demo.decrypted, original_len)
    );
    println!("decrypted hex : {}", to_hex(&demo.decrypted));

    if demo.decrypted != plaintext {
        exit_with_message("client demo failed: decrypted plaintext does not match input");
    }
}

fn execute_demo(key_size: KeySize, plaintext: Block) -> DemoResult {
    match key_size {
        KeySize::Bits128 => {
            let key = hex_to_array::<16>(AES128_KEY_HEX);
            let aes = Aes128::new(key);
            let ciphertext = aes.encrypt_block(plaintext);
            let decrypted = aes.decrypt_block(ciphertext);
            DemoResult {
                key_hex: to_hex(&key),
                ciphertext,
                decrypted,
            }
        }
        KeySize::Bits192 => {
            let key = hex_to_array::<24>(AES192_KEY_HEX);
            let aes = Aes192::new(key);
            let ciphertext = aes.encrypt_block(plaintext);
            let decrypted = aes.decrypt_block(ciphertext);
            DemoResult {
                key_hex: to_hex(&key),
                ciphertext,
                decrypted,
            }
        }
        KeySize::Bits256 => {
            let key = hex_to_array::<32>(AES256_KEY_HEX);
            let aes = Aes256::new(key);
            let ciphertext = aes.encrypt_block(plaintext);
            let decrypted = aes.decrypt_block(ciphertext);
            DemoResult {
                key_hex: to_hex(&key),
                ciphertext,
                decrypted,
            }
        }
    }
}

#[derive(Clone, Debug)]
struct DemoResult {
    key_hex: String,
    ciphertext: Block,
    decrypted: Block,
}

fn parse_key_size(input: &str) -> Result<KeySize, String> {
    match input.trim() {
        "128" => Ok(KeySize::Bits128),
        "192" => Ok(KeySize::Bits192),
        "256" => Ok(KeySize::Bits256),
        other => Err(format!(
            "unsupported key size '{other}', expected 128, 192, or 256"
        )),
    }
}

fn text_to_block(text: &str) -> Result<(Block, usize), String> {
    let bytes = text.as_bytes();
    if bytes.len() > 16 {
        return Err(format!(
            "expected at most 16 bytes of text, got {} bytes",
            bytes.len()
        ));
    }

    let mut block = [0u8; 16];
    block[..bytes.len()].copy_from_slice(bytes);
    Ok((block, bytes.len()))
}

fn prompt(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input)
}

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  cargo run --manifest-path client_demo/Cargo.toml");
    eprintln!(
        "  cargo run --manifest-path client_demo/Cargo.toml -- --size 128|192|256 --text \"hello\""
    );
}

fn exit_with_message(message: &str) -> ! {
    eprintln!("{message}");
    process::exit(1);
}

fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
    let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(cleaned.len() % 2 == 0, "hex string must have even length");

    let mut out = [0u8; N];
    for (index, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        assert!(index < N, "expected {N} bytes, got more");
        let piece = std::str::from_utf8(chunk).expect("valid UTF-8 hex");
        out[index] = u8::from_str_radix(piece, 16).expect("valid hex");
    }

    assert_eq!(cleaned.len() / 2, N, "expected {N} bytes");
    out
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut out, "{byte:02x}").expect("write hex");
    }
    out
}

fn bytes_to_text(bytes: &Block, original_len: usize) -> String {
    String::from_utf8_lossy(&bytes[..original_len]).into_owned()
}
