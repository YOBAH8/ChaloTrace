use std::{env, error::Error, time::SystemTime};

use chalotrace::client::ChaloTraceClient;
use ed25519_dalek::SigningKey;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let server_url = env::var("CHALOTRACE_URL")?;
    let private_key = env::var("CHALOTRACE_SIGNING_KEY")?;
    let batch_id = env::args()
        .nth(1)
        .ok_or("usage: submit_checkpoint <batch-id> <event-type> <location>")?;
    let event_type = env::args().nth(2).ok_or("event type is required")?;
    let location = env::args().nth(3).ok_or("location is required")?;

    let private_key: [u8; 32] = hex::decode(private_key)?
        .try_into()
        .map_err(|_| "CHALOTRACE_SIGNING_KEY must be 64 hexadecimal characters")?;
    let signing_key = SigningKey::from_bytes(&private_key);
    let client = ChaloTraceClient::new(&server_url, signing_key)?;
    let occurred_at = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs() as i64;

    let receipt = client
        .append_next(&batch_id, &event_type, &location, occurred_at)
        .await?;
    println!(
        "Accepted sequence {} with event hash {}",
        receipt.sequence, receipt.event_hash
    );
    Ok(())
}
