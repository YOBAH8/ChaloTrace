use ed25519_dalek::SigningKey;
use rand_core::OsRng;

fn main() {
    let signing_key = SigningKey::generate(&mut OsRng);
    println!(
        "Public key: {}",
        hex::encode(signing_key.verifying_key().to_bytes())
    );
    println!("Private key: {}", hex::encode(signing_key.to_bytes()));
    eprintln!("Store the private key securely. Never share or commit it.");
}
