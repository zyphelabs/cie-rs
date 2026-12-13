//! cargo run --example read --features pcsc
use cie::{Cie, PcscTransport};
use pcsc::{Context, Protocols, Scope, ShareMode};
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let context = Context::establish(Scope::User)?;
    let readers = context.list_readers_owned()?;
    let reader = readers.first().ok_or("No PC/SC reader connected")?;
    eprintln!(
        "Using {}. Place the card on the reader.",
        reader.to_string_lossy()
    );
    let can = Zeroizing::new(rpassword::prompt_password("Six-digit CAN: ")?);
    let card = context.connect(reader, ShareMode::Exclusive, Protocols::ANY)?;
    let mut transport = PcscTransport::new(&card);
    let document = Cie::new(&mut transport).read_with_can(&can)?;
    println!(
        "Italian TD1 read, {} portrait(s). Authenticity has not been verified.",
        document.portraits()?.len()
    );
    Ok(())
}
