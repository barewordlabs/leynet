//! Transfer a local artifact between two real loopback peers.
//! Supply a regular source file and an unused destination in a private directory.
use leynet_host::{Error, LeyNet, MemoryStorage, Result, identity::Identity};

async fn node() -> Result<LeyNet> {
    LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.files")
        .storage(MemoryStorage::default())
        .build()
        .await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let source = args.next().ok_or(Error::Configuration)?;
    let target = args.next().ok_or(Error::Configuration)?;
    if args.next().is_some() {
        return Err(Error::Configuration);
    }
    let (owner, member) = tokio::try_join!(node(), node())?;
    let invitation = owner.invite().await?;
    let (sender, receiver) = tokio::try_join!(owner.accept(), member.pair(invitation))?;
    let (sent, received) = tokio::try_join!(
        sender.send_file("documents", source),
        receiver.receive_file("documents", target, 1024 * 1024 * 1024),
    )?;
    if sent != received {
        return Err(Error::State);
    }
    println!(
        "Verified {} bytes, resumed at byte {}",
        sent.bytes, sent.resumed_from
    );
    Ok(())
}
