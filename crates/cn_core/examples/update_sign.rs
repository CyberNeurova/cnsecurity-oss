//! The offline half of update signing, used through `scripts\update-key-gen.ps1` and
//! `scripts\sign-update.ps1`. Nothing here runs in the app.
//!
//!   update_sign keygen <private-key-file>
//!       Make a new key. Refuses to overwrite a file. Prints the public key.
//!   update_sign sign <installer> <private-key-file> <version> [product]
//!       Prints the base64 signature for the manifest, after checking it verifies.
//!       `product` is the app the installer is for: `cyberneurova` (CyberNeurova
//!       Desktop, the default), `cnsecurity` (the CLI) or `cnsecurity-desktop`. Each product's signature starts
//!       with its own name, so one product never accepts another's installer.
//!   update_sign public <private-key-file>
//!       Prints the public key of an existing private key.
//!
//! The private key file holds 64 hex characters (the Ed25519 seed). No secret is ever
//! written to stdout or stderr.

use std::path::Path;
use std::process::ExitCode;

use base64::Engine as _;
use cn_core::api::updates::{update_signed_message_for, verify_update_signature_for, SignatureCheck, UpdateKey};
use cn_core::plugins::verify::sha256_file;
use ed25519_dalek::{Signer, SigningKey};
use ring::rand::{SecureRandom, SystemRandom};

fn read_key(path: &Path) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("can't read the key file: {e}"))?;
    let bytes = hex::decode(text.trim()).map_err(|_| "the key file isn't a key".to_string())?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| "the key file isn't a key".to_string())?;
    Ok(SigningKey::from_bytes(&seed))
}

fn keygen(path: &Path) -> Result<(), String> {
    let mut seed = [0u8; 32];
    SystemRandom::new().fill(&mut seed).map_err(|_| "the system's random source failed".to_string())?;
    let sk = SigningKey::from_bytes(&seed);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("can't create {}: {e} (an existing key is never overwritten)", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    use std::io::Write;
    file.write_all(hex::encode(seed).as_bytes()).map_err(|e| e.to_string())?;
    println!("{}", hex::encode(sk.verifying_key().to_bytes()));
    Ok(())
}

fn sign(installer: &Path, key_path: &Path, version: &str, product: &str) -> Result<(), String> {
    if !["cyberneurova", "cnsecurity", "cnsecurity-desktop"].contains(&product) {
        return Err(format!("unknown product {product:?}: use cyberneurova, cnsecurity or cnsecurity-desktop"));
    }
    let prefix = format!("{product}-update-v1");
    let sk = read_key(key_path)?;
    let hash = sha256_file(installer).map_err(|e| format!("can't read the installer: {e}"))?;
    let message = update_signed_message_for(&prefix, version, &hash);
    let signature = base64::engine::general_purpose::STANDARD.encode(sk.sign(&message).to_bytes());
    // The same check the app makes, before anyone publishes this.
    let check = verify_update_signature_for(&prefix, &UpdateKey::Real(sk.verifying_key().to_bytes()), version, &hash, Some(&signature));
    if check != Ok(SignatureCheck::Verified) {
        return Err(format!("the signature didn't verify: {check:?}"));
    }
    println!("{signature}");
    eprintln!("signed {} for {product} as version {version}, sha256 {hash}", installer.display());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["keygen", path] => keygen(Path::new(path)),
        ["sign", installer, key, version] => sign(Path::new(installer), Path::new(key), version, "cyberneurova"),
        ["sign", installer, key, version, product] => sign(Path::new(installer), Path::new(key), version, product),
        ["public", key] => read_key(Path::new(key)).map(|sk| println!("{}", hex::encode(sk.verifying_key().to_bytes()))),
        _ => Err("usage: update_sign keygen <key-file> | sign <installer> <key-file> <version> [cyberneurova|cnsecurity|cnsecurity-desktop] | public <key-file>".to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
