//! A complete two-party exchange. Run with cargo run -p leynet-host --example documents.
use leynet_host::{LeyNet, MemoryStorage, Result, identity::Identity};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let owner = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .build()
        .await?;
    let code = owner.invite().await?;
    let document = b"An encrypted, ordered document.";
    let receiver = async {
        let peer = owner.accept().await?;
        let channel = peer
            .channel("documents")
            .reliable()
            .ordered()
            .open()
            .await?;
        let received = channel.receive().await?;
        assert_eq!(received, document);
        channel.send(b"received").await?;
        Ok::<_, leynet_host::Error>(())
    };
    let sender = async {
        let identity = Identity::generate()?;
        let storage = MemoryStorage::default();
        let network = LeyNet::builder()
            .identity(identity)
            .namespace("com.example.workspace")
            .storage(storage)
            .build()
            .await?;

        let peer = network.pair(code).await?;
        let channel = peer
            .channel("documents")
            .reliable()
            .ordered()
            .open()
            .await?;

        channel.send(document).await?;
        assert_eq!(channel.receive().await?, b"received");
        Ok::<_, leynet_host::Error>(())
    };
    tokio::try_join!(receiver, sender)?;
    println!("Document delivered and receipt verified");
    Ok(())
}
