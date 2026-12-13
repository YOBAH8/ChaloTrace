use std::{
    env,
    error::Error,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use chalotrace::connect_database;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    if Path::new(".env").is_file() {
        dotenvy::dotenv()?;
    }

    let database_url =
        env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://chalo_trace.db?mode=rwc".to_owned());
    let destination = env::args()
        .nth(1)
        .ok_or("usage: cargo run --example anchor_heads -- <new-manifest-file>")?;
    let destination_path = PathBuf::from(&destination);
    let database = connect_database(&database_url).await?;
    let manifest = database.create_head_manifest().await?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination_path)?;
    file.write_all(&manifest)?;
    file.sync_all()?;
    drop(file);

    let status = Command::new("ots")
        .arg("stamp")
        .arg(&destination_path)
        .status()?;
    if !status.success() {
        return Err(format!("OpenTimestamps stamping failed with status {status}").into());
    }

    println!(
        "OpenTimestamps proof requested for {}.ots",
        destination_path.display()
    );
    Ok(())
}
