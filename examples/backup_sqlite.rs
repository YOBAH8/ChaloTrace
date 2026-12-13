use std::{env, error::Error, path::Path};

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
        .ok_or("usage: cargo run --example backup_sqlite -- <new-backup-file>")?;
    let database = connect_database(&database_url).await?;
    database.backup_sqlite(Path::new(&destination)).await?;
    println!("SQLite backup created at {destination}");
    Ok(())
}
