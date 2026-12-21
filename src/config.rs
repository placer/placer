//! Placer configuration file

mod cache;
mod file_config;
mod log;
mod quarantine;
mod source;

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::Error;

pub use self::cache::CacheConfig;
pub use self::file_config::{FileConfig, HookConfig};
pub use self::log::LogConfig;
pub use self::quarantine::QuarantineConfig;
pub use self::source::SourceConfig;

/// Toplevel attributes of a placer configuration file
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Path to a TOML file containing keyring configuration
    pub keyrings: PathBuf,

    /// Sources where new/updated packs are fetched from
    pub sources: BTreeMap<String, SourceConfig>,

    /// Legacy logging configuration, retained for parsing existing files only.
    pub log: Option<LogConfig>,

    /// Legacy cache configuration, retained for parsing existing files only.
    pub cache: Option<CacheConfig>,

    /// Legacy quarantine configuration, retained for parsing existing files only.
    pub quarantine: Option<QuarantineConfig>,

    /// File to be placed
    pub files: BTreeMap<PathBuf, FileConfig>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let filename = path.to_string_lossy().to_string();

        let mut file =
            File::open(path).map_err(|e| err!(Config, "couldn't open {}: {}", filename, e))?;

        let mut data = String::new();
        file.read_to_string(&mut data)?;

        let config: Self = toml::from_str(&data)
            .map_err(|e| err!(Config, "couldn't parse {}: {}", filename, e))?;
        config.validate()?;
        Ok(config)
    }

    /// Check the supported source topology and every local pack reference.
    pub fn validate(&self) -> Result<(), Error> {
        ensure!(
            self.sources.len() == 1 && self.sources.contains_key("http"),
            Config,
            "configure exactly one source named 'http'"
        );
        let source = &self.sources["http"];
        ensure!(!source.packs.is_empty(), Config, "no HTTP packs configured");

        let mut resources = BTreeSet::new();
        for (label, resource) in &source.packs {
            ensure!(!label.is_empty(), Config, "pack labels must not be empty");
            ensure!(
                !resource.is_empty()
                    && resource.len() <= 4096
                    && !resource.chars().any(char::is_whitespace),
                Config,
                "invalid resource URL for pack '{}'",
                label
            );
            let parsed = url::Url::parse(resource)
                .map_err(|e| err!(Config, "invalid resource URL for pack '{}': {}", label, e))?;
            ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                Config,
                "pack '{}' requires an HTTP or HTTPS URL",
                label
            );
            ensure!(
                resources.insert(resource),
                Config,
                "duplicate resource URL for pack '{}'",
                label
            );
        }

        for (path, file) in &self.files {
            ensure!(
                source.packs.contains_key(&file.pack),
                Config,
                "file '{}' references unconfigured pack '{}'",
                path.display(),
                file.pack
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn example_matches_the_configuration_schema() {
        let config: Config = toml::from_str(include_str!("../placer.toml.example")).unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn unsupported_source_and_unknown_pack_are_reported() {
        let mut config: Config = toml::from_str(include_str!("../placer.toml.example")).unwrap();
        config.sources.clear();
        assert!(config.validate().unwrap_err().to_string().contains("http"));

        let mut config: Config = toml::from_str(include_str!("../placer.toml.example")).unwrap();
        config.files.values_mut().next().unwrap().pack = "missing".to_owned();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("unconfigured pack")
        );
    }
}
