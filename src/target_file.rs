//! Attributes of files-to-be-placed, derived from a validated configuration

use slog::Logger;
use std::collections::BTreeMap;
use std::fs::{File, Permissions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use users::{Groups, Users, UsersCache, gid_t, uid_t};

use crate::config::{FileConfig, HookConfig};
use crate::error::Error;
use crate::hook::Hook;

/// Prefix prepended to temporary files placer is placing
pub const PLACER_TEMPFILE_PREFIX: &str = ".placer-tmp-";

/// Target file to-be-placed
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetFile {
    /// Canonicalized path to file
    pub path: PathBuf,

    /// Name of the pack this file belongs to
    // TODO: find some better way to model this
    pub pack: String,

    /// POSIX user ID
    pub uid: uid_t,

    /// POSIX group ID
    pub gid: gid_t,

    /// POSIX file permissions
    pub permissions: Permissions,

    /// Before hooks
    pub before_hooks: Vec<Hook>,

    /// After hooks
    pub after_hooks: Vec<Hook>,
}

impl TargetFile {
    /// Create file properties, parsing mode and resolving uid/gid from user/group names
    pub fn new(
        non_canonical_path: &Path,
        config: &FileConfig,
        users_cache: &mut UsersCache,
    ) -> Result<Self, Error> {
        let non_canonical_parent = non_canonical_path
            .parent()
            .ok_or_else(|| err!(Config, "bad path: {}", non_canonical_path.to_string_lossy()))?;

        let canonical_parent = non_canonical_parent.canonicalize().map_err(|e| {
            err!(
                Config,
                "error canonicalizing path: {} ({})",
                non_canonical_parent.to_string_lossy(),
                e
            )
        })?;

        let filename = non_canonical_path.file_name().ok_or_else(|| {
            err!(
                Config,
                "path has no filename: {}",
                non_canonical_path.display()
            )
        })?;
        let canonical_path = canonical_parent.join(filename);

        // Disallow non-canonical paths in configuration
        ensure!(
            non_canonical_path == canonical_path,
            Config,
            "non-canonical path: {} (expected {})",
            non_canonical_path.to_string_lossy(),
            canonical_path.to_string_lossy()
        );

        let user = users_cache
            .get_user_by_name(&config.user)
            .ok_or_else(|| err!(Config, "invalid user: {}", &config.user))?;

        let group = users_cache
            .get_group_by_name(&config.group)
            .ok_or_else(|| err!(Config, "invalid group: {}", &config.group))?;

        let mode = u32::from_str_radix(&config.mode, 8)
            .map_err(|e| err!(Config, "bad mode: {} ({:?})", &config.mode, e))?;
        ensure!(
            mode <= 0o7777,
            Config,
            "file mode must contain only permission bits: {}",
            config.mode
        );
        let permissions = Permissions::from_mode(mode);

        Ok(Self {
            path: canonical_path,
            pack: config.pack.clone(),
            uid: user.uid(),
            gid: group.gid(),
            permissions,
            before_hooks: process_hook_configs(&config.before_hooks, users_cache)?,
            after_hooks: process_hook_configs(&config.after_hooks, users_cache)?,
        })
    }

    /// Create a tempfile containing data to-be-placed, run all before hooks
    /// against it, and if they all succeed overwrite the target file, then
    /// run any after hooks
    pub fn place(&self, body: &[u8], log: &Logger) -> Result<(), Error> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| err!(Io, "target has no parent"))?;
        let parent_directory = File::open(parent)?;

        // Stage beside the destination so the final rename stays on one filesystem.
        // tempfile creates a new private file and removes it if validation fails.
        // The configured parent directory must be administrator-controlled.
        let mut staged = tempfile::Builder::new()
            .prefix(PLACER_TEMPFILE_PREFIX)
            .tempfile_in(parent)?;
        staged.write_all(body)?;

        // Set ownership through the open file, then apply the exact mode. chown
        // can clear special permission bits, and creation modes are filtered by
        // umask, so chmod belongs after writing and setting ownership.
        fchown(staged.as_file(), Some(self.uid), Some(self.gid))?;
        staged.as_file().set_permissions(self.permissions.clone())?;

        // Run before hooks
        for hook in &self.before_hooks {
            debug!(
                log,
                "[file:{}] Running before hook: {}",
                self.path.to_string_lossy(),
                hook.path.to_string_lossy(),
            );

            hook.run(staged.path())?;
        }

        // Flush the validated file before replacing the destination. Persist is
        // atomic for this individual file; a pack is not a multi-file transaction.
        staged.as_file().sync_all()?;
        staged
            .persist(&self.path)
            .map_err(|error| Error::from(error.error))?;
        let directory_sync_error = parent_directory.sync_all().err();
        if let Some(error) = &directory_sync_error {
            warn!(
                log,
                "installed {} but could not sync its directory: {}",
                self.path.display(),
                error
            );
        }

        // Run after hooks
        for hook in &self.after_hooks {
            debug!(
                log,
                "[file:{}] Running after hook: {}",
                self.path.to_string_lossy(),
                hook.path.to_string_lossy(),
            );

            hook.run(&self.path).map_err(|error| {
                err!(
                    Hook,
                    "installed '{}' but after-hook failed: {}",
                    self.path.display(),
                    error
                )
            })?;
        }

        // Once renamed, the new file is visible. Run its after-hooks even if
        // directory syncing failed, then report the durability failure clearly.
        if let Some(error) = directory_sync_error {
            fail!(
                Io,
                "installed '{}' but could not sync its directory: {}",
                self.path.display(),
                error
            );
        }

        Ok(())
    }
}

// Process hook configurations and convert them into `Hook` structs
fn process_hook_configs(
    hooks: &Option<BTreeMap<PathBuf, HookConfig>>,
    cache: &mut UsersCache,
) -> Result<Vec<Hook>, Error> {
    let mut result = vec![];

    if let Some(hooks) = hooks {
        for (path, hook_config) in hooks {
            result.push(Hook::new(path, hook_config, cache)?);
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{PLACER_TEMPFILE_PREFIX, TargetFile};
    use crate::hook::Hook;
    use slog::Logger;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    fn target(path: &Path) -> TargetFile {
        TargetFile {
            path: path.to_owned(),
            pack: "base".to_owned(),
            uid: users::get_current_uid(),
            gid: users::get_current_gid(),
            permissions: Permissions::from_mode(0o640),
            before_hooks: Vec::new(),
            after_hooks: Vec::new(),
        }
    }

    fn shell_hook(command: &str, args: &[&str]) -> Hook {
        let mut hook_args = vec!["-c".into(), command.into(), "placer-test".into()];
        hook_args.extend(args.iter().map(Into::into));
        Hook {
            path: "/bin/sh".into(),
            uid: users::get_current_uid(),
            gid: users::get_current_gid(),
            args: hook_args,
            timeout: std::time::Duration::from_secs(30),
        }
    }

    #[test]
    fn hooks_see_the_staged_file_then_the_installed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        fs::write(&path, b"old").unwrap();
        let mut target = target(&path);
        target.before_hooks.push(shell_hook(
            "test \"$1\" != \"$2\" && test \"$(cat \"$1\")\" = new && test \"$(cat \"$2\")\" = old",
            &["%f", path.to_str().unwrap()],
        ));
        target.after_hooks.push(shell_hook(
            "test \"$1\" = \"$2\" && test \"$(cat \"$1\")\" = new",
            &["%f", path.to_str().unwrap()],
        ));
        let log = Logger::root(slog::Discard, o!());
        target.place(b"new", &log).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o640);
        assert_eq!(metadata.uid(), target.uid);
        assert_eq!(metadata.gid(), target.gid);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_validation_keeps_the_original_and_cleans_up_staging() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        fs::write(&path, b"old").unwrap();
        let mut target = target(&path);
        target.before_hooks.push(shell_hook("exit 1", &[]));
        assert!(
            target
                .place(b"new", &Logger::root(slog::Discard, o!()))
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(fs::read_dir(dir.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(PLACER_TEMPFILE_PREFIX)
        }));
    }

    #[test]
    fn after_hook_failure_does_not_roll_back_the_installed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        fs::write(&path, b"old").unwrap();
        let mut target = target(&path);
        target.after_hooks.push(shell_hook("exit 1", &[]));
        assert!(
            target
                .place(b"new", &Logger::root(slog::Discard, o!()))
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }
}
