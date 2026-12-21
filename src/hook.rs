//! Commands which are run either before or after placing a file

use rustix::process::{Pid, Signal, kill_process_group};
use std::ffi::OsString;
use std::io;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use users::{Groups, Users, UsersCache, gid_t, uid_t};

use crate::config::HookConfig;
use crate::error::Error;

/// Magic argument which is replaced with a path to the file
pub const FILENAME_PLACEHOLDER: &str = "%f";

/// Command to run before/after placing a file
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hook {
    /// Path to the command to be run
    pub path: PathBuf,

    /// POSIX user ID to run the hook as
    pub uid: uid_t,

    /// POSIX group ID to run the hook as
    pub gid: gid_t,

    /// Arguments to pass to the hook
    pub args: Vec<OsString>,

    /// Maximum running time before terminating the hook's process group.
    pub timeout: Duration,
}

impl Hook {
    /// Validate HookConfig and create a hook to be run
    pub fn new(
        non_canonical_path: &Path,
        config: &HookConfig,
        users_cache: &mut UsersCache,
    ) -> Result<Self, Error> {
        let timeout = Duration::from_secs(config.timeout_seconds);
        ensure!(
            !timeout.is_zero() && Instant::now().checked_add(timeout).is_some(),
            Config,
            "hook timeout-seconds must be positive and representable"
        );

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
                "hook path has no filename: {}",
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

        let mut args = vec![];

        if let Some(config_args) = &config.args {
            for arg in config_args {
                args.push(OsString::from(arg));
            }
        }

        Ok(Self {
            path: canonical_path,
            uid: user.uid(),
            gid: group.gid(),
            args,
            timeout,
        })
    }

    /// Run a foreground hook with closed input and a timeout.
    ///
    /// Descendants must remain in the assigned process group for timeout cleanup.
    /// Cleanup requires permission to signal the child and its process group.
    /// This method does not install signal handlers; service shutdown cleanup
    /// belongs to the service manager.
    pub fn run(&self, file_path: &Path) -> Result<(), Error> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| err!(Hook, "hook timeout is too large"))?;
        let mut subprocess = Command::new(&self.path)
            .uid(self.uid)
            .gid(self.gid)
            .stdin(Stdio::null())
            .process_group(0)
            .args(self.args.iter().map(|a| {
                if a == FILENAME_PLACEHOLDER {
                    file_path.as_os_str()
                } else {
                    a.as_os_str()
                }
            }))
            .spawn()
            .map_err(|e| err!(Hook, "[hook:{}] {}", &self.path.to_string_lossy(), e))?;

        let group = Pid::from_child(&subprocess);
        let exit_status = loop {
            match subprocess.try_wait() {
                // try_wait has reaped the child. Leave immediately without
                // signaling its old group, whose ID could now be reused.
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    // ECHILD means this process no longer owns an unreaped
                    // child. Its numeric ID is no longer safe to signal.
                    if error.raw_os_error() != Some(rustix::io::Errno::CHILD.raw_os_error()) {
                        terminate(&mut subprocess, group).map_err(|cleanup| {
                            err!(
                                Hook,
                                "[hook:{}] wait failed: {}; cleanup failed: {}",
                                self.path.display(),
                                error,
                                cleanup
                            )
                        })?;
                    }
                    fail!(
                        Hook,
                        "[hook:{}] wait failed: {}",
                        self.path.display(),
                        error
                    );
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                terminate(&mut subprocess, group).map_err(|error| {
                    err!(
                        Hook,
                        "[hook:{}] timed out; cleanup failed: {}",
                        self.path.display(),
                        error
                    )
                })?;
                fail!(
                    Hook,
                    "[hook:{}] timed out after {:?}",
                    self.path.display(),
                    self.timeout
                );
            }
            thread::sleep(remaining.min(Duration::from_millis(25)));
        };

        match exit_status.code() {
            Some(0) => Ok(()),
            Some(code) => fail!(
                Hook,
                "[hook:{}] exited with non-zero error code: {}",
                &self.path.to_string_lossy(),
                code
            ),
            None => fail!(
                Hook,
                "[hook:{}] killed by signal {}",
                &self.path.to_string_lossy(),
                exit_status.signal().unwrap()
            ),
        }
    }
}

/// Terminate an unreaped hook and its group, then collect the direct child.
fn terminate(child: &mut Child, group: Pid) -> io::Result<()> {
    let group_error = kill_process_group(group, Signal::KILL)
        .err()
        .filter(|error| *error != rustix::io::Errno::SRCH);

    // Also target the direct child if it moved itself out of the original group.
    // A failed group signal must not prevent this independent cleanup attempt.
    if let Err(error) = child.kill()
        && error.raw_os_error() != Some(rustix::io::Errno::SRCH.raw_os_error())
    {
        // Waiting after a permission error could block past the timeout.
        return Err(error);
    }

    // Reap after successful termination, including when the child was already
    // gone. Retain any group error because descendants may still be running.
    child.wait()?;
    group_error.map_or(Ok(()), |error| Err(error.into()))
}

#[cfg(test)]
mod tests {
    use super::Hook;
    use crate::config::HookConfig;
    use rustix::io::Errno;
    use rustix::process::{Pid, test_kill_process};
    use std::fs;
    use std::path::Path;
    use std::time::Duration;
    use users::UsersCache;

    fn shell(command: &str) -> Hook {
        Hook {
            path: "/bin/sh".into(),
            uid: users::get_current_uid(),
            gid: users::get_current_gid(),
            args: ["-c", command, "placer-test", "%f"]
                .map(Into::into)
                .to_vec(),
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn timeout_defaults_and_invalid_values() {
        let mut config: HookConfig = toml::from_str("user = 'unused'\ngroup = 'unused'").unwrap();
        assert_eq!(config.timeout_seconds, 30);
        for seconds in [0, u64::MAX] {
            config.timeout_seconds = seconds;
            let error =
                Hook::new(Path::new("/bin/sh"), &config, &mut UsersCache::new()).unwrap_err();
            assert!(error.to_string().contains("timeout-seconds"));
        }
    }

    #[test]
    fn input_is_closed_and_exit_status_is_reported() {
        shell("if read value; then exit 9; fi")
            .run(Path::new("unused"))
            .unwrap();
        let error = shell("exit 17").run(Path::new("unused")).unwrap_err();
        assert!(error.to_string().contains("error code: 17"));
    }

    #[test]
    fn timeout_terminates_and_reaps_the_direct_child() {
        let directory = tempfile::tempdir().unwrap();
        let pid_path = directory.path().join("pid");
        let error = shell("printf '%s\\n' \"$$\" > \"$1\"; exec sleep 30")
            .run(&pid_path)
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        let pid = fs::read_to_string(pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            test_kill_process(Pid::from_raw(pid).unwrap()),
            Err(Errno::SRCH)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn timeout_also_terminates_a_descendant_in_the_group() {
        let directory = tempfile::tempdir().unwrap();
        let pid_path = directory.path().join("pid");
        shell("sleep 30 & printf '%s\\n' \"$!\" > \"$1\"; wait")
            .run(&pid_path)
            .unwrap_err();
        let pid: u32 = fs::read_to_string(pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            // An orphan may remain a zombie until its new parent reaps it.
            // Either disappearance or a zombie state proves it is no longer running.
            let state = fs::read_to_string(format!("/proc/{pid}/stat"));
            if state
                .as_ref()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                || state.is_ok_and(|text| text.rsplit_once(") ").unwrap().1.starts_with('Z'))
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "hook descendant is still running"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
