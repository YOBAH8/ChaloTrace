use std::{env, error::Error, fs::OpenOptions, io::Write, path::Path};

use ed25519_dalek::SigningKey;
use rand_core::OsRng;

fn main() -> Result<(), Box<dyn Error>> {
    let path = env::args()
        .nth(1)
        .ok_or("usage: generate_signer <private-key-file>")?;
    let path = Path::new(&path);
    let signing_key = SigningKey::generate(&mut OsRng);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(path)?;
    file.write_all(hex::encode(signing_key.to_bytes()).as_bytes())?;
    file.sync_all()?;
    println!(
        "Public key: {}",
        hex::encode(signing_key.verifying_key().to_bytes())
    );
    eprintln!(
        "Private key saved to {}. Keep it secret and backed up securely.",
        path.display()
    );
    Ok(())
}
