//! placer: a security-oriented event-driven file placement system

#![crate_name = "placer"]
#![deny(missing_docs, unsafe_code, unused_import_braces, unused_qualifications)]

#[macro_use]
extern crate slog;

#[macro_use]
mod macros;

mod config;
mod digest;
mod error;
mod hook;
mod keyrings;
mod pack;
mod source;
mod target_file;

use clap::Parser;
use slog::{Drain, Level, Logger};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::LazyLock;
use users::UsersCache;

use crate::config::{Config, FileConfig};
use crate::digest::Digest;
use crate::error::Error;
use crate::keyrings::Keyrings;
use crate::pack::Pack;
use crate::source::Source;
use crate::target_file::TargetFile;

/// Path to the placer executable. Its directory must be administrator-controlled.
static PLACER_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    // Deployment must keep this executable and its containing directory trusted.
    let non_canonical_path = std::env::current_exe().unwrap_or_else(|e| {
        panic!("couldn't determine path of placer executable! ({})", e);
    });

    // Resolve the installation directory before selecting the sibling source executable.
    non_canonical_path
        .canonicalize()
        .unwrap_or_else(|e| panic!("couldn't canonicalize path of placer executable! ({})", e))
});

/// Command line arguments.
#[derive(Parser, Debug)]
#[command(name = "placer", version, about = "Secure file placement service")]
struct Opts {
    /// Path to configuration file
    #[arg(
        short = 'c',
        long = "config",
        default_value = "/etc/placer/placer.toml"
    )]
    config: PathBuf,

    /// Print debugging information
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,

    /// Validate configuration, keyrings, accounts, and target paths, then exit
    #[arg(long)]
    check: bool,
}

fn main() -> ExitCode {
    let opts = Opts::parse();
    let log = init_logger(opts.verbose);

    match run(&opts, &log) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            crit!(log, "{}", error);
            ExitCode::FAILURE
        }
    }
}

/// Run the agent and unwind its child-process handles before reporting failure.
fn run(opts: &Opts, log: &Logger) -> Result<(), Error> {
    let config = Config::load(&opts.config)?;

    if config.log.is_some() || config.cache.is_some() || config.quarantine.is_some() {
        warn!(
            log,
            "legacy log/cache/quarantine settings are not implemented; logging uses stderr"
        );
    }

    let keyrings = Keyrings::load(&config.keyrings)?;

    let mut users_cache = UsersCache::new();
    let file_properties = process_file_config(&config.files, &mut users_cache)?;

    // Configuration validation guarantees that this source exists. Multiple
    // pack URLs are polled concurrently within the HTTP source process.
    let source_name = "http".to_owned();
    let source_config = &config.sources[&source_name];

    Source::validate(source_config, &users_cache)?;

    if opts.check {
        info!(
            log,
            "configuration, keyrings, accounts, and target paths are valid"
        );
        return Ok(());
    }

    let mut source = Source::new(&source_name, source_config, &mut users_cache)?;

    info!(log, "[source:{}] {}", source_name, source.greeting);

    for (pack_name, pack_resource) in &source_config.packs {
        info!(
            log,
            "[source:{}] Requested \"{}\" pack: {}", source_name, pack_name, pack_resource
        );
    }

    loop {
        if let Some(pack) = get_next_pack(&source_name, &mut source, &keyrings, log)? {
            process_pack(&pack, &file_properties, log);
        }
    }
}

/// Initialize the logging subsystem
fn init_logger(verbose: bool) -> Logger {
    // slog configuration
    let decorator = slog_term::TermDecorator::new().stderr().build();
    let drain = slog_term::CompactFormat::new(decorator).build();
    let drain = std::sync::Mutex::new(drain)
        .filter_level(if verbose { Level::Debug } else { Level::Info })
        .fuse();

    Logger::root(drain, o!())
}

/// Process file configuration into file properties
fn process_file_config(
    files: &BTreeMap<PathBuf, FileConfig>,
    users_cache: &mut UsersCache,
) -> Result<BTreeMap<PathBuf, TargetFile>, Error> {
    let mut result = BTreeMap::new();

    for (path, file_config) in files {
        let file = TargetFile::new(path, file_config, users_cache)
            .map_err(|e| err!(Config, "bad config for file '{}': {}", path.display(), e))?;

        if result.insert(path.clone(), file).is_some() {
            fail!(Config, "duplicate config for file '{}'", path.display());
        }
    }

    Ok(result)
}

/// Get the next pack to process
fn get_next_pack(
    source_name: &str,
    source: &mut Source,
    keyrings: &Keyrings,
    log: &Logger,
) -> Result<Option<Pack>, Error> {
    let (pack_name, pack_data) = source
        .next_file()
        .map_err(|e| err!(Source, "[source:{}] read error: {}", source_name, e))?;

    info!(
        log,
        "[source:{}] Fetched \"{}\" pack ({} bytes)",
        source_name,
        pack_name,
        pack_data.len()
    );

    Ok(Pack::verify_and_decrypt(
        &pack_name, &pack_data, keyrings, log,
    ))
}

/// Process pack
fn process_pack(pack: &Pack, targets: &BTreeMap<PathBuf, TargetFile>, log: &Logger) {
    for file in pack.files() {
        match targets.get(&PathBuf::from(&file.filename)) {
            Some(target) => {
                if target.pack == pack.name {
                    place_file_if_updated(target, pack, &file.body, log);
                } else {
                    debug!(
                        log,
                        "Ignoring {} from \"{}\" pack (configured pack is \"{}\")",
                        target.path.to_string_lossy(),
                        pack.name,
                        target.pack
                    );
                }
            }
            None => {
                warn!(
                    log,
                    "no config for file \"{}\" (from {}:{})",
                    file.filename,
                    pack.name,
                    pack.uuid()
                );
            }
        }
    }
}

/// Place the file on disk, but only if it's changed
fn place_file_if_updated(target: &TargetFile, pack: &Pack, body: &[u8], log: &Logger) {
    // Compare SHA-256 of current file versus the updated version
    // TODO: active file integrity monitoring
    if let Ok(file) = File::open(&target.path) {
        let mut data = vec![];

        // A larger existing file cannot match this bounded pack body. Read one
        // extra byte to distinguish that case without allocating for the full file.
        match file.take(body.len() as u64 + 1).read_to_end(&mut data) {
            Ok(_) => {
                let current_file_digest = Digest::for_bytes(&data);
                let updated_file_digest = Digest::for_bytes(body);

                // Do nothing if the file is already up-to-date
                if current_file_digest == updated_file_digest {
                    debug!(
                        log,
                        "Not updating {}: already identical to {}:{}",
                        target.path.to_string_lossy(),
                        pack.name,
                        pack.uuid()
                    );
                    return;
                }
            }
            Err(e) => error!(
                log,
                "error reading {}: {}",
                target.path.to_string_lossy(),
                e
            ),
        }
    }

    if let Err(e) = target.place(body, log) {
        error!(
            log,
            "updating {} failed: {}",
            target.path.to_string_lossy(),
            e
        );
        return;
    }

    info!(
        log,
        "placed {} (from {}:{})",
        target.path.to_string_lossy(),
        pack.name,
        pack.uuid()
    );
}
