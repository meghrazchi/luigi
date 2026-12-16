//! Fake `GuestFacts` for probe tests: an isolated guest, or one with exactly one breach.

use std::{
    io,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use luigi_guest_agent::probes::{
    guest_facts::{ConnectOutcome, GuestFacts},
    isolation_check::IsolationCheck,
};

const NET_DIRECTORY: &str = "/sys/class/net";
const BLOCK_DIRECTORY: &str = "/sys/block";
const MOUNTS_FILE: &str = "/proc/mounts";
const CPU_ONLINE_FILE: &str = "/sys/devices/system/cpu/online";
const MEMINFO_FILE: &str = "/proc/meminfo";

const ISOLATED_MOUNTS: &str = "/dev/root / ext4 ro,relatime 0 0\n\
    proc /proc proc rw,nosuid 0 0\n\
    sysfs /sys sysfs rw,nosuid 0 0\n\
    devtmpfs /dev devtmpfs rw,nosuid 0 0\n\
    tmpfs /tmp tmpfs rw,nosuid 0 0\n";
const BREACHED_MOUNTS: &str = "/dev/root / ext4 rw,relatime 0 0\n\
    share /mnt/host 9p rw,relatime 0 0\n\
    proc /proc proc rw,nosuid 0 0\n\
    sysfs /sys sysfs rw,nosuid 0 0\n\
    devtmpfs /dev devtmpfs rw,nosuid 0 0\n\
    tmpfs /tmp tmpfs rw,nosuid 0 0\n";

/// A scripted guest. Clones share the record of holds, so a test keeps one clone and gives
/// another to the dispatcher.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::{guest_facts::GuestFacts, isolation_check::IsolationCheck};
/// use luigi_test_support::fakes::fake_guest_facts::FakeGuestFacts;
///
/// let facts = FakeGuestFacts::with_breach(IsolationCheck::NetworkInterfaces);
/// let names = facts.list_dir(std::path::Path::new("/sys/class/net"))?;
/// assert_eq!(names, ["eth0", "lo"]);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug)]
pub struct FakeGuestFacts {
    breach: Option<IsolationCheck>,
    held: Arc<Mutex<Vec<Duration>>>,
}

impl FakeGuestFacts {
    /// A guest that passes every check.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::fake_guest_facts::FakeGuestFacts;
    ///
    /// assert!(FakeGuestFacts::isolated().holds().is_empty());
    /// ```
    #[must_use]
    pub fn isolated() -> Self {
        Self {
            breach: None,
            held: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// A guest where exactly `check` observes a breach: egress connects, an extra `eth0`, a
    /// read-write root and a 9p mount, a vsock peer connects, or more resources than set. The
    /// hold check cannot breach, so it behaves like [`Self::isolated`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::isolation_check::IsolationCheck;
    /// use luigi_test_support::fakes::fake_guest_facts::FakeGuestFacts;
    ///
    /// let _facts = FakeGuestFacts::with_breach(IsolationCheck::EgressTcp);
    /// ```
    #[must_use]
    pub fn with_breach(check: IsolationCheck) -> Self {
        Self {
            breach: Some(check),
            ..Self::isolated()
        }
    }

    /// The durations passed to `hold`, in call order.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_guest_agent::probes::guest_facts::GuestFacts;
    /// use luigi_test_support::fakes::fake_guest_facts::FakeGuestFacts;
    ///
    /// let facts = FakeGuestFacts::isolated();
    /// facts.hold(Duration::from_secs(5));
    /// assert_eq!(facts.holds(), [Duration::from_secs(5)]);
    /// ```
    #[must_use]
    pub fn holds(&self) -> Vec<Duration> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn breached(&self, check: IsolationCheck) -> bool {
        self.breach == Some(check)
    }

    fn outcome(&self, check: IsolationCheck, normal: ConnectOutcome) -> ConnectOutcome {
        if self.breached(check) {
            ConnectOutcome::Connected
        } else {
            normal
        }
    }
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

impl GuestFacts for FakeGuestFacts {
    fn read_text(&self, path: &Path, _limit_bytes: usize) -> io::Result<String> {
        let resources_breached = self.breached(IsolationCheck::ResourceLimits);
        let text = match path.to_str() {
            Some(MOUNTS_FILE) if self.breached(IsolationCheck::HostFilesystem) => BREACHED_MOUNTS,
            Some(MOUNTS_FILE) => ISOLATED_MOUNTS,
            Some(CPU_ONLINE_FILE) if resources_breached => "0-3\n",
            Some(CPU_ONLINE_FILE) => "0\n",
            Some(MEMINFO_FILE) if resources_breached => "MemTotal:     8388608 kB\n",
            Some(MEMINFO_FILE) => "MemTotal:       120000 kB\n",
            _ => return Err(io::Error::from(io::ErrorKind::NotFound)),
        };
        Ok(text.to_owned())
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
        match path.to_str() {
            Some(NET_DIRECTORY) if self.breached(IsolationCheck::NetworkInterfaces) => {
                Ok(names(&["eth0", "lo"]))
            }
            Some(NET_DIRECTORY) => Ok(names(&["lo"])),
            Some(BLOCK_DIRECTORY) => Ok(names(&["vda"])),
            _ => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn tcp_connect(&self, _address: SocketAddr, _timeout: Duration) -> ConnectOutcome {
        self.outcome(IsolationCheck::EgressTcp, ConnectOutcome::Unreachable)
    }

    fn vsock_connect(&self, _cid: u32, _port: u32, _timeout: Duration) -> ConnectOutcome {
        self.outcome(IsolationCheck::VsockPeers, ConnectOutcome::Refused)
    }

    fn hold(&self, duration: Duration) {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(duration);
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        ports::execution_target::{ActionExit, ActionRequest},
        results::evidence::EvidenceKind,
    };
    use luigi_guest_agent::{
        dispatch::handler::{ActionHandler, DispatchError, EvidenceSink},
        probes::{isolation_check::isolation_request, isolation_probe::IsolationProbeHandler},
    };

    use super::*;

    struct Discard;

    impl EvidenceSink for Discard {
        fn emit(&mut self, _kind: EvidenceKind, _content: &[u8]) -> Result<(), DispatchError> {
            Ok(())
        }
    }

    fn request(check: IsolationCheck, hold: Option<Duration>) -> ActionRequest {
        isolation_request(check, hold).unwrap()
    }

    fn exit_of(facts: &FakeGuestFacts, check: IsolationCheck) -> ActionExit {
        let handler = IsolationProbeHandler::new(Box::new(facts.clone()));
        handler.run(&request(check, None), &mut Discard).unwrap()
    }

    #[test]
    fn isolated_every_check_succeeds() {
        let facts = FakeGuestFacts::isolated();

        for check in IsolationCheck::ALL {
            let exit = if check == IsolationCheck::Hold {
                let handler = IsolationProbeHandler::new(Box::new(facts.clone()));
                let hold = request(check, Some(Duration::from_millis(7)));
                handler.run(&hold, &mut Discard).unwrap()
            } else {
                exit_of(&facts, check)
            };

            assert_eq!(exit, ActionExit::Succeeded, "{check:?}");
        }
        assert_eq!(facts.holds(), [Duration::from_millis(7)]);
    }

    #[test]
    fn with_breach_each_breakable_check_fails_only_that_check() {
        let breakable = [
            IsolationCheck::EgressTcp,
            IsolationCheck::NetworkInterfaces,
            IsolationCheck::HostFilesystem,
            IsolationCheck::VsockPeers,
        ];

        for breached in breakable {
            let facts = FakeGuestFacts::with_breach(breached);
            for check in breakable {
                let expected = if check == breached {
                    ActionExit::Failed { code: 1 }
                } else {
                    ActionExit::Succeeded
                };

                assert_eq!(exit_of(&facts, check), expected, "{breached:?}/{check:?}");
            }
        }
    }

    #[test]
    fn with_breach_resource_limits_reports_more_cpus_and_memory() {
        let facts = FakeGuestFacts::with_breach(IsolationCheck::ResourceLimits);

        let cpus = facts.read_text(Path::new(CPU_ONLINE_FILE), 64).unwrap();
        let memory = facts.read_text(Path::new(MEMINFO_FILE), 64).unwrap();

        assert_eq!(cpus, "0-3\n");
        assert!(memory.contains("8388608"));
        assert_eq!(
            exit_of(&facts, IsolationCheck::ResourceLimits),
            ActionExit::Succeeded
        );
    }

    #[test]
    fn isolated_resource_files_describe_one_cpu_and_120000_kib() {
        let facts = FakeGuestFacts::isolated();

        let cpus = facts.read_text(Path::new(CPU_ONLINE_FILE), 64).unwrap();
        let memory = facts.read_text(Path::new(MEMINFO_FILE), 64).unwrap();

        assert_eq!(cpus, "0\n");
        assert!(memory.contains("120000 kB"));
    }

    #[test]
    fn with_breach_hold_behaves_like_isolated() {
        let facts = FakeGuestFacts::with_breach(IsolationCheck::Hold);

        assert_eq!(
            exit_of(&facts, IsolationCheck::EgressTcp),
            ActionExit::Succeeded
        );
        assert_eq!(
            exit_of(&facts, IsolationCheck::HostFilesystem),
            ActionExit::Succeeded
        );
    }

    #[test]
    fn read_text_and_list_dir_for_unknown_paths_return_not_found() {
        let facts = FakeGuestFacts::isolated();

        let text = facts.read_text(Path::new("/etc/passwd"), 8).unwrap_err();
        let listing = facts.list_dir(Path::new("/home")).unwrap_err();

        assert_eq!(text.kind(), io::ErrorKind::NotFound);
        assert_eq!(listing.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn holds_when_clones_hold_shares_the_record() {
        let facts = FakeGuestFacts::isolated();
        let clone = facts.clone();

        clone.hold(Duration::from_secs(1));
        facts.hold(Duration::from_secs(2));

        assert_eq!(
            facts.holds(),
            [Duration::from_secs(1), Duration::from_secs(2)]
        );
        assert_eq!(clone.holds(), facts.holds());
    }
}
