use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use freenet_cas::{
    customer, files,
    node::{Node, DEFAULT_URL},
    provider::{self, Provider, Terms},
};
use freenet_cas_client::{describe, unix_now};
use freenet_cas_types::{account_id, public_key, ProviderRef, Receipt, Root};
use tracing_subscriber::EnvFilter;

/// Content-addressed storage on Freenet.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// WebSocket API of the Freenet node to use.
    #[arg(long, global = true, env = "FREENET_CAS_NODE", default_value = DEFAULT_URL)]
    node: String,
    /// Seconds to wait for the node to answer one request.
    #[arg(long, global = true, default_value_t = 120)]
    timeout: u64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a storage provider.
    #[command(subcommand)]
    Provider(ProviderCommand),
    /// Create an account key and print the public key to give to a provider.
    NewAccount { key_file: PathBuf },
    /// Upload a file and print its root.
    Put {
        file: PathBuf,
        /// Also pin it, with this provider.
        #[arg(long, requires = "account")]
        provider: Option<ProviderRef>,
        /// Account key file.
        #[arg(long, requires = "provider")]
        account: Option<PathBuf>,
        #[command(flatten)]
        wait: Wait,
    },
    /// Ask a provider to hold an uploaded root, or renew it.
    Pin {
        root: Root,
        #[arg(long)]
        provider: ProviderRef,
        /// Account key file.
        #[arg(long)]
        account: PathBuf,
        #[command(flatten)]
        wait: Wait,
    },
    /// Show a provider's receipt for a root. Fails unless it is held.
    Status {
        root: Root,
        #[arg(long)]
        provider: ProviderRef,
        /// Account key file.
        #[arg(long)]
        account: PathBuf,
    },
    /// Fetch a root's content.
    Get {
        root: Root,
        /// Where to write it; standard output if omitted.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Provider to ask if the network no longer has it.
        #[arg(long)]
        provider: Option<ProviderRef>,
        #[command(flatten)]
        wait: Wait,
    },
}

#[derive(Args)]
struct Wait {
    /// Seconds to wait for the provider to act.
    #[arg(long, default_value_t = 300)]
    wait: u64,
}

impl Wait {
    fn duration(&self) -> Duration {
        Duration::from_secs(self.wait)
    }
}

#[derive(Subcommand)]
enum ProviderCommand {
    /// Create a provider directory with new keys, and print its reference.
    Init {
        dir: PathBuf,
        /// Split the public re-seed queue into 2^N shards.
        #[arg(long, default_value_t = 0)]
        shard_bits: u8,
        /// Give each account 2^N outbox pages, of 768 held roots each.
        #[arg(long, default_value_t = 2)]
        page_bits: u8,
    },
    /// Print the reference to give to customers.
    Ref { dir: PathBuf },
    /// Re-sign the descriptor after an upgrade, or replace the operator key.
    /// Stop the provider first.
    Sign {
        dir: PathBuf,
        /// The provider key, if it is kept elsewhere [default: DIR/provider.key].
        #[arg(long)]
        key: Option<PathBuf>,
        /// Create a new operator key and retire the old one.
        #[arg(long)]
        rotate: bool,
    },
    /// Add a customer or change their terms. Takes effect without a restart.
    SetAccount {
        dir: PathBuf,
        /// Public key printed by `new-account`.
        account: String,
        #[arg(long, default_value_t = 90)]
        lease_days: u64,
        #[arg(long)]
        max_bytes: u64,
        /// Service label copied into receipts.
        #[arg(long, default_value = "")]
        label: String,
    },
    /// Serve pins and re-seed requests until stopped.
    Run {
        dir: PathBuf,
        /// Seconds between checks for requests. Notifications usually come sooner.
        #[arg(long, default_value_t = 10)]
        interval: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("warn,freenet_cas=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .init();

    let cli = Cli::parse();
    let timeout = Duration::from_secs(cli.timeout);
    let mut node = Node::new(&cli.node, timeout);
    match cli.command {
        Command::Provider(ProviderCommand::Init {
            dir,
            shard_bits,
            page_bits,
        }) => {
            provider::init(&dir, shard_bits, page_bits)?;
            println!("{}", provider::reference(&dir)?);
        }
        Command::Provider(ProviderCommand::Ref { dir }) => {
            println!("{}", provider::reference(&dir)?);
        }
        Command::Provider(ProviderCommand::Sign { dir, key, rotate }) => {
            let key = key.unwrap_or_else(|| dir.join("provider.key"));
            provider::sign(&dir, &key, rotate)?;
        }
        Command::Provider(ProviderCommand::SetAccount {
            dir,
            account,
            lease_days,
            max_bytes,
            label,
        }) => provider::set_account(
            &dir,
            &account,
            Terms {
                lease_days,
                max_bytes,
                label,
            },
        )?,
        Command::Provider(ProviderCommand::Run { dir, interval }) => {
            let provider = Provider::open(&dir)?;
            let interval = Duration::from_secs(interval.max(1));
            tokio::select! {
                result = provider.run(&cli.node, timeout, interval) => result?,
                result = tokio::signal::ctrl_c() => result?,
            }
        }
        Command::NewAccount { key_file } => {
            let key = files::create_key(&key_file)?;
            println!("{}", bs58::encode(&public_key(&key)[..]).into_string());
        }
        Command::Put {
            file,
            provider,
            account,
            wait,
        } => {
            // Read up front, so a bad key file fails before a long upload.
            let account = account.map(|path| files::read_key(&path)).transpose()?;
            let content =
                File::open(&file).with_context(|| format!("opening {}", file.display()))?;
            let root = customer::upload(&mut node, content).await?;
            println!("{root}");
            if let (Some(provider), Some(account)) = (provider, account) {
                let provider = freenet_cas_client::Provider::resolve(&mut node, &provider).await?;
                let receipt = provider
                    .pin(&mut node, &account, &root, wait.duration())
                    .await?;
                report(&receipt)?;
            }
        }
        Command::Pin {
            root,
            provider,
            account,
            wait,
        } => {
            let account = files::read_key(&account)?;
            let provider = freenet_cas_client::Provider::resolve(&mut node, &provider).await?;
            let receipt = provider
                .pin(&mut node, &account, &root, wait.duration())
                .await?;
            report(&receipt)?;
        }
        Command::Status {
            root,
            provider,
            account,
        } => {
            let id = account_id(&public_key(&files::read_key(&account)?));
            let provider = freenet_cas_client::Provider::resolve(&mut node, &provider).await?;
            match provider.receipt(&mut node, &id, &root.id).await? {
                Some(receipt) => report(&receipt)?,
                None => bail!("no receipt for {root}"),
            }
        }
        Command::Get {
            root,
            output,
            provider,
            wait,
        } => {
            let provider = match provider {
                Some(p) => Some(freenet_cas_client::Provider::resolve(&mut node, &p).await?),
                None => None,
            };
            let provider = provider.as_ref();
            let wait = wait.duration();
            match output {
                Some(path) => {
                    // Written beside the target, so a failed download leaves
                    // nothing that looks complete.
                    let mut temp = new_output(files::parent(&path))?;
                    customer::download(&mut node, &root, provider, wait, &mut temp).await?;
                    temp.persist(&path)?;
                }
                None => {
                    let mut out = io::stdout();
                    customer::download(&mut node, &root, provider, wait, &mut out).await?;
                    out.flush()?;
                }
            }
        }
    }
    Ok(())
}

/// A temporary file that gets ordinary permissions, not the private ones
/// temporary files default to.
fn new_output(dir: &Path) -> Result<tempfile::NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o666));
    }
    Ok(builder.tempfile_in(dir)?)
}

/// Print a receipt, and fail unless it is a promise in force.
fn report(receipt: &Receipt) -> Result<()> {
    let text = describe(receipt);
    if !receipt.is_live(unix_now()) {
        bail!("{text}");
    }
    println!("{text}");
    Ok(())
}
