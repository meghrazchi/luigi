//! What the Mac offers: its macOS version, its chip, nested virtualization, and `limactl`
//! (ADR-0080 b, c).
//!
//! Nested virtualization is available only on an Apple chip of the M3 generation or later on
//! macOS 15 or later. Anything that cannot be read or parsed counts as "not available", with the
//! reason, so an unknown Mac takes the gVisor path instead of failing inside the VM.

use std::{fmt, time::Duration};

use luigi_core::ports::host_command::{
    HostCommand, HostCommandError, HostCommandOutput, HostCommandPort,
};

use super::settings::LimaSettings;

/// The program that prints the macOS version.
pub const SW_VERS_PROGRAM: &str = "/usr/bin/sw_vers";
/// The program that prints the chip name.
pub const SYSCTL_PROGRAM: &str = "/usr/sbin/sysctl";
/// The oldest macOS with nested virtualization.
pub const NESTED_MINIMUM_MACOS_MAJOR: u32 = 15;
/// The oldest Apple chip generation with nested virtualization (M3).
pub const NESTED_MINIMUM_CHIP_GENERATION: u32 = 3;
/// The oldest Lima Luigi works with: the first with `networkOpts.hostLoopback`.
pub const MINIMUM_LIMA_VERSION: LimaVersion = LimaVersion {
    major: 2,
    minor: 3,
    patch: 0,
};
/// The time limit of each fact read.
pub const FACT_TIMEOUT: Duration = Duration::from_secs(30);
/// What to run when Lima is missing.
pub const INSTALL_HINT: &str = "brew install lima";
/// What to run when Lima is too old.
pub const UPGRADE_HINT: &str = "brew upgrade lima";

/// Reads the leading number of `text`, ignoring a suffix such as `-rc.0`.
fn leading_number(text: &str) -> Option<u32> {
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// A dotted version: `major.minor.patch`, with missing parts as `0`.
fn parse_dotted(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.trim().split('.');
    let major = leading_number(parts.next().unwrap_or_default())?;
    let minor = parts.next().map_or(Some(0), leading_number)?;
    let patch = parts.next().map_or(Some(0), leading_number)?;
    Some((major, minor, patch))
}

/// A macOS version, as `sw_vers -productVersion` prints it.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::host_facts::MacosVersion;
///
/// let version = MacosVersion::parse("15.3.1").unwrap();
/// assert_eq!(version.major, 15);
/// assert_eq!(version.to_string(), "15.3.1");
/// assert_eq!(MacosVersion::parse("26").unwrap().to_string(), "26.0");
/// assert!(MacosVersion::parse("unknown").is_none());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MacosVersion {
    /// The major version, such as `15`.
    pub major: u32,
    /// The minor version.
    pub minor: u32,
    /// The patch version, `0` when not printed.
    pub patch: u32,
}

impl MacosVersion {
    /// Parses `15.3.1`, `15.3` or `26`.
    ///
    /// # Examples
    ///
    /// See [`MacosVersion`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        parse_dotted(text).map(|(major, minor, patch)| Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for MacosVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.patch == 0 {
            write!(formatter, "{}.{}", self.major, self.minor)
        } else {
            write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
        }
    }
}

/// The Mac's chip, from `sysctl -n machdep.cpu.brand_string`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::host_facts::MacChip;
///
/// assert_eq!(MacChip::parse("Apple M3 Pro"), MacChip::Apple { generation: 3 });
/// assert_eq!(MacChip::parse("Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"), MacChip::Intel);
/// assert_eq!(MacChip::parse("Apple A18"), MacChip::Unknown);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacChip {
    /// An Apple M-series chip of this generation (`M4 Pro` is generation 4).
    Apple {
        /// The generation number.
        generation: u32,
    },
    /// An Intel chip.
    Intel,
    /// A chip name Luigi does not know.
    Unknown,
}

impl MacChip {
    /// Parses a brand string such as `Apple M4` or `Intel(R) Core(TM) i9`.
    ///
    /// # Examples
    ///
    /// See [`MacChip`].
    #[must_use]
    pub fn parse(brand: &str) -> Self {
        let brand = brand.trim();
        if brand.starts_with("Intel") {
            return Self::Intel;
        }
        brand
            .strip_prefix("Apple M")
            .and_then(leading_number)
            .map_or(Self::Unknown, |generation| Self::Apple { generation })
    }
}

/// Whether the Mac can run a VM inside Luigi's VM, and why not.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::host_facts::{MacChip, MacosVersion, NestedVirtualization};
///
/// let newer_mac = NestedVirtualization::decide(
///     MacosVersion::parse("15.1"),
///     Some(MacChip::Apple { generation: 4 }),
/// );
/// assert!(newer_mac.is_available());
/// let older_mac = NestedVirtualization::decide(
///     MacosVersion::parse("15.1"),
///     Some(MacChip::Apple { generation: 2 }),
/// );
/// assert_eq!(
///     older_mac,
///     NestedVirtualization::Unavailable { reason: "Apple M2 is older than M3".to_owned() }
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NestedVirtualization {
    /// Apple M3 or later on macOS 15 or later.
    Available,
    /// Not available, or not known to be.
    Unavailable {
        /// Why, in a few words.
        reason: String,
    },
}

impl NestedVirtualization {
    /// Decides from the macOS version and the chip; `None` means it could not be read.
    ///
    /// # Examples
    ///
    /// See [`NestedVirtualization`].
    #[must_use]
    pub fn decide(macos: Option<MacosVersion>, chip: Option<MacChip>) -> Self {
        let unavailable = |reason: String| Self::Unavailable { reason };
        match (macos, chip) {
            (None, _) => unavailable("the macOS version could not be read".to_owned()),
            (Some(version), _) if version.major < NESTED_MINIMUM_MACOS_MAJOR => unavailable(
                format!("macOS {version} is older than {NESTED_MINIMUM_MACOS_MAJOR}"),
            ),
            (_, None) => unavailable("the chip could not be read".to_owned()),
            (_, Some(MacChip::Intel)) => {
                unavailable("Intel Macs have no nested virtualization".to_owned())
            }
            (_, Some(MacChip::Unknown)) => {
                unavailable("the chip is not one Luigi knows".to_owned())
            }
            (_, Some(MacChip::Apple { generation }))
                if generation < NESTED_MINIMUM_CHIP_GENERATION =>
            {
                unavailable(format!(
                    "Apple M{generation} is older than M{NESTED_MINIMUM_CHIP_GENERATION}"
                ))
            }
            (Some(_), Some(MacChip::Apple { .. })) => Self::Available,
        }
    }

    /// True when nested virtualization is available.
    ///
    /// # Examples
    ///
    /// See [`NestedVirtualization`].
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }
}

/// What Luigi read about the Mac.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::host_command::HostCommandOutput;
/// use luigi_sandbox::lima::host_facts::MacFacts;
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let fake = ScriptedHostCommand::new();
/// fake.answer(&["sw_vers"], Ok(HostCommandOutput::success("15.3\n")));
/// fake.answer(&["sysctl"], Ok(HostCommandOutput::success("Apple M4\n")));
///
/// let facts = MacFacts::read(&fake);
/// assert_eq!(facts.chip_name.as_deref(), Some("Apple M4"));
/// assert!(facts.nested_virtualization().is_available());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacFacts {
    /// The macOS version, when it could be read.
    pub macos_version: Option<MacosVersion>,
    /// The chip's brand string, when it could be read.
    pub chip_name: Option<String>,
}

impl MacFacts {
    /// Reads the macOS version and the chip through `runner`.
    ///
    /// # Examples
    ///
    /// See [`MacFacts`].
    #[must_use]
    pub fn read(runner: &dyn HostCommandPort) -> Self {
        let read_line = |program: &str, arguments: &[&str]| {
            runner
                .run(&HostCommand::new(
                    program,
                    arguments.iter().copied(),
                    FACT_TIMEOUT,
                ))
                .ok()
                .filter(HostCommandOutput::is_success)
                .map(|output| output.stdout_line().to_owned())
                .filter(|line| !line.is_empty())
        };
        Self {
            macos_version: read_line(SW_VERS_PROGRAM, &["-productVersion"])
                .as_deref()
                .and_then(MacosVersion::parse),
            chip_name: read_line(SYSCTL_PROGRAM, &["-n", "machdep.cpu.brand_string"]),
        }
    }

    /// Whether nested virtualization is available on this Mac.
    ///
    /// # Examples
    ///
    /// See [`MacFacts`].
    #[must_use]
    pub fn nested_virtualization(&self) -> NestedVirtualization {
        NestedVirtualization::decide(
            self.macos_version,
            self.chip_name.as_deref().map(MacChip::parse),
        )
    }
}

/// A Lima version, from `limactl --version`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::host_facts::{LimaVersion, MINIMUM_LIMA_VERSION};
///
/// let version = LimaVersion::parse("limactl version 2.3.1").unwrap();
/// assert!(version >= MINIMUM_LIMA_VERSION);
/// assert_eq!(version.to_string(), "2.3.1");
/// assert!(LimaVersion::parse("limactl version HEAD-1a2b3c").is_none());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LimaVersion {
    /// The major version.
    pub major: u32,
    /// The minor version.
    pub minor: u32,
    /// The patch version.
    pub patch: u32,
}

impl LimaVersion {
    /// Parses the last word of `limactl --version`, with or without a leading `v`.
    ///
    /// # Examples
    ///
    /// See [`LimaVersion`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let word = text.split_whitespace().last()?;
        parse_dotted(word.trim_start_matches('v')).map(|(major, minor, patch)| Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for LimaVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Whether `limactl` is there and new enough.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::host_command::HostCommandOutput;
/// use luigi_sandbox::lima::{host_facts::LimactlState, settings::LimaSettings};
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let settings = LimaSettings::from_environment(&|_| None);
/// let fake = ScriptedHostCommand::new();
/// assert_eq!(LimactlState::read(&fake, &settings).slug(), "missing");
///
/// fake.answer(&["limactl", "--version"], Ok(HostCommandOutput::success("limactl version 2.3.1")));
/// assert!(LimactlState::read(&fake, &settings).is_ready());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimactlState {
    /// Lima 2.3.0 or later.
    Ready {
        /// The version.
        version: LimaVersion,
    },
    /// Not installed, or not where [`super::settings::LIMACTL_BIN_ENV`] says.
    Missing,
    /// Installed but older than [`MINIMUM_LIMA_VERSION`].
    TooOld {
        /// The version.
        version: LimaVersion,
    },
    /// Installed, but its version could not be read.
    Unreadable {
        /// Why.
        reason: String,
    },
}

impl LimactlState {
    /// Runs `limactl --version` through `runner`.
    ///
    /// # Examples
    ///
    /// See [`LimactlState`].
    #[must_use]
    pub fn read(runner: &dyn HostCommandPort, settings: &LimaSettings) -> Self {
        match runner.run(&settings.version_command(FACT_TIMEOUT)) {
            Err(HostCommandError::NotFound { .. }) => Self::Missing,
            Err(error) => Self::Unreadable {
                reason: error.to_string(),
            },
            Ok(output) if !output.is_success() => Self::Unreadable {
                reason: format!("`limactl --version` failed: {}", output.last_message()),
            },
            Ok(output) => match LimaVersion::parse(output.stdout_line()) {
                Some(version) if version >= MINIMUM_LIMA_VERSION => Self::Ready { version },
                Some(version) => Self::TooOld { version },
                None => Self::Unreadable {
                    reason: format!("`limactl --version` printed `{}`", output.stdout_line()),
                },
            },
        }
    }

    /// The stable slug: `ready`, `missing`, `too-old` or `unreadable`.
    ///
    /// # Examples
    ///
    /// See [`LimactlState`].
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "ready",
            Self::Missing => "missing",
            Self::TooOld { .. } => "too-old",
            Self::Unreadable { .. } => "unreadable",
        }
    }

    /// True when Lima is installed and new enough.
    ///
    /// # Examples
    ///
    /// See [`LimactlState`].
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
}

#[cfg(test)]
mod tests {
    use luigi_test_support::fakes::host_command::ScriptedHostCommand;

    use super::*;

    #[test]
    fn decide_names_each_reason_nested_virtualization_is_unavailable() {
        let reason = |macos: &str, chip: Option<&str>| match NestedVirtualization::decide(
            MacosVersion::parse(macos),
            chip.map(MacChip::parse),
        ) {
            NestedVirtualization::Available => "available".to_owned(),
            NestedVirtualization::Unavailable { reason } => reason,
        };

        assert_eq!(
            reason("", Some("Apple M4")),
            "the macOS version could not be read"
        );
        assert_eq!(
            reason("14.6.1", Some("Apple M4")),
            "macOS 14.6.1 is older than 15"
        );
        assert_eq!(reason("15.0", None), "the chip could not be read");
        assert_eq!(
            reason("15.0", Some("Intel(R) Core(TM) i9")),
            "Intel Macs have no nested virtualization"
        );
        assert_eq!(
            reason("15.0", Some("Virtual CPU")),
            "the chip is not one Luigi knows"
        );
        assert_eq!(
            reason("15.0", Some("Apple M1 Max")),
            "Apple M1 is older than M3"
        );
        assert_eq!(reason("26.1", Some("Apple M3")), "available");
    }

    #[test]
    fn versions_and_chips_display_and_parse_every_form() {
        assert_eq!(MacosVersion::parse("26").unwrap().to_string(), "26.0");
        assert_eq!(MacosVersion::parse("15.3.1").unwrap().to_string(), "15.3.1");
        assert_eq!(
            LimaVersion::parse("limactl version 2.3.1")
                .unwrap()
                .to_string(),
            "2.3.1"
        );
        assert_eq!(
            MacChip::parse(" Apple M4 Max "),
            MacChip::Apple { generation: 4 }
        );
        assert_eq!(MacChip::parse("Intel(R) Xeon(R)"), MacChip::Intel);
        assert_eq!(MacChip::parse("Apple Mx"), MacChip::Unknown);
        assert!(NestedVirtualization::Available.is_available());
    }

    #[test]
    fn parse_rejects_versions_with_unreadable_parts() {
        assert!(MacosVersion::parse("15.x").is_none());
        assert!(MacosVersion::parse("15.1.y").is_none());
        assert!(LimaVersion::parse("").is_none());
        assert_eq!(
            LimaVersion::parse("limactl version v2.4.0-rc.0"),
            Some(LimaVersion {
                major: 2,
                minor: 4,
                patch: 0
            })
        );
    }

    #[test]
    fn read_when_a_fact_program_fails_or_prints_nothing_leaves_the_fact_unknown() {
        let fake = ScriptedHostCommand::new();
        fake.answer(&["sw_vers"], Ok(HostCommandOutput::failure(1, "no")));
        fake.answer(&["sysctl"], Ok(HostCommandOutput::success("  \n")));

        let facts = MacFacts::read(&fake);

        assert_eq!(facts.macos_version, None);
        assert_eq!(facts.chip_name, None);
        assert_eq!(
            fake.call_lines(),
            [
                "sw_vers -productVersion",
                "sysctl -n machdep.cpu.brand_string"
            ]
        );
    }

    #[test]
    fn read_limactl_when_it_is_not_installed_is_missing() {
        let settings = LimaSettings::from_environment(&|_| None);

        let state = LimactlState::read(&ScriptedHostCommand::new(), &settings);

        assert_eq!(state, LimactlState::Missing);
        assert_eq!(state.slug(), "missing");
    }

    #[test]
    fn read_limactl_reports_old_unreadable_failing_and_stuck_versions() {
        let settings = LimaSettings::from_environment(&|_| None);
        let state_for = |answer| {
            let fake = ScriptedHostCommand::new();
            fake.answer(&["limactl", "--version"], answer);
            LimactlState::read(&fake, &settings)
        };

        let old = state_for(Ok(HostCommandOutput::success("limactl version 1.2.1")));
        let odd = state_for(Ok(HostCommandOutput::success("limactl version HEAD")));
        let failing = state_for(Ok(HostCommandOutput::failure(2, "broken install")));
        let stuck = state_for(Err(HostCommandError::TimedOut {
            command: "limactl --version".to_owned(),
            timeout: FACT_TIMEOUT,
        }));

        assert_eq!(old.slug(), "too-old");
        assert_eq!(
            old,
            LimactlState::TooOld {
                version: LimaVersion {
                    major: 1,
                    minor: 2,
                    patch: 1
                }
            }
        );
        assert!(matches!(odd, LimactlState::Unreadable { reason } if reason.contains("HEAD")));
        assert!(
            matches!(failing, LimactlState::Unreadable { reason } if reason.contains("broken install"))
        );
        assert_eq!(stuck.slug(), "unreadable");
        assert!(!stuck.is_ready());
    }
}
