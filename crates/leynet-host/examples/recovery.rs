//! Queue a document during a policy pause, then deliver and inspect its receipt.
//! MemoryStorage keeps this example local to the process. For a restart, use
//! FileStorage and supply the same persistent identity when reopening.
use leynet_host::{
    ChannelKind, ConnectionState, Delivery, Error, LeyNet, MemoryStorage, PeerLimits,
    RecoveryOutcome, Result, identity::Identity,
};
use std::time::Duration;

async fn endpoint() -> Result<LeyNet> {
    LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .build()
        .await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (owner, guest) = tokio::try_join!(endpoint(), endpoint())?;
    let code = owner.invite().await?;
    let (peer, sender) = tokio::try_join!(owner.accept(), guest.pair(code))?;
    let mut listener = guest.listen("documents").allow([sender.id()]);

    peer.set_limits(PeerLimits {
        channel_kinds: !(1 << ChannelKind::Messages as u8),
        ..Default::default()
    })?;
    let status = peer.connectivity()?;
    assert_eq!(status.state, ConnectionState::Paused);
    println!("{}", status.action);

    let book = owner.recovery();
    let key = "draft-1";
    let document = b"One queued document";
    // Release the staging lease so a recovery pass can claim the entry.
    book.stage(key, "documents", [peer.id()], document).await?;
    let budget = Duration::from_secs(5);
    let pass = book.resume_safe(budget).await?;
    assert_eq!(pass[0].outcome, RecoveryOutcome::Deferred);

    peer.set_limits(PeerLimits::default())?;
    let receive = async {
        let channel = listener.accept_when_ready().await?;
        assert_eq!(channel.receive().await?, document);
        Ok::<_, Error>(())
    };
    let deliver = async {
        let pass = book.resume_safe(budget).await?;
        if pass[0].outcome != RecoveryOutcome::Completed {
            println!("{}", pass[0].action);
            return Err(Error::Unavailable);
        }
        let receipt = book.publication(key).await?.receipt();
        assert_eq!(
            receipt.recipients[&peer.id().text()],
            Delivery::Acknowledged
        );
        book.archive(key).await
    };
    tokio::try_join!(receive, deliver)?;
    assert!(book.resume_safe(budget).await?.is_empty());
    println!("Queued document delivered and receipt archived");
    Ok(())
}
