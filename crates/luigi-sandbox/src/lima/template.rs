//! The bundled Lima instance template, `sandbox-images/lima/luigi-sandbox.yaml` (ADR-0080 d).
//!
//! The tests below check every rule of ADR-0080 (d) against the file, so a change that adds a
//! mount, a port forward or an unpinned image fails here.

/// The template, as checked in.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::template::BUNDLED_TEMPLATE;
///
/// assert!(BUNDLED_TEMPLATE.contains("vmType: vz"));
/// ```
pub const BUNDLED_TEMPLATE: &str =
    include_str!("../../../../sandbox-images/lima/luigi-sandbox.yaml");

/// The `--set` expression that turns nested virtualization off on Macs without it.
pub const NESTED_OFF_EXPRESSION: &str = ".nestedVirtualization = false";

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines of the template without comments and trailing spaces.
    fn setting_lines() -> Vec<&'static str> {
        BUNDLED_TEMPLATE
            .lines()
            .map(str::trim_end)
            .filter(|line| !line.trim_start().starts_with('#') && !line.is_empty())
            .collect()
    }

    fn has_line(expected: &str) -> bool {
        setting_lines().contains(&expected)
    }

    #[test]
    fn template_uses_vz_with_nested_virtualization_and_needs_lima_2_3() {
        assert!(has_line("vmType: vz"));
        assert!(has_line("nestedVirtualization: true"));
        assert!(has_line("minimumLimaVersion: 2.3.0"));
    }

    #[test]
    fn template_pins_every_image_by_a_sha256_digest_from_a_dated_release() {
        let lines = setting_lines();
        let locations: Vec<&str> = lines
            .iter()
            .filter_map(|line| line.trim_start().strip_prefix("- location: "))
            .collect();
        let digests: Vec<&str> = lines
            .iter()
            .filter_map(|line| line.trim_start().strip_prefix("digest: \"sha256:"))
            .collect();

        assert_eq!(locations.len(), 2);
        assert_eq!(digests.len(), locations.len());
        assert!(
            locations
                .iter()
                .all(|location| location.contains("/release-2"))
        );
        assert!(
            locations
                .iter()
                .all(|location| location.starts_with("\"https://"))
        );
        assert!(digests.iter().all(|digest| {
            let hex = digest.trim_end_matches('"');
            hex.len() == 64 && hex.chars().all(|character| character.is_ascii_hexdigit())
        }));
        assert!(has_line("    arch: aarch64"));
        assert!(has_line("    arch: x86_64"));
    }

    #[test]
    fn template_has_no_mounts_networks_forwarded_agents_or_containerd() {
        assert!(has_line("mounts: []"));
        assert!(has_line("networks: []"));
        assert!(has_line("  hostLoopback: false"));
        assert!(has_line("propagateProxyEnv: false"));
        assert!(has_line("  forwardAgent: false"));
        assert!(has_line("  forwardX11: false"));
        assert!(has_line("  loadDotSSHPubKeys: false"));
        assert!(has_line("  system: false"));
        assert!(has_line("  user: false"));
        assert!(has_line("      enabled: false"));
        assert!(!BUNDLED_TEMPLATE.contains("writable: true"));
        assert!(!BUNDLED_TEMPLATE.contains("hostSocket"));
    }

    #[test]
    fn template_forwards_no_port_on_any_guest_address() {
        let lines = setting_lines();
        let forwards: Vec<&str> = lines
            .iter()
            .skip_while(|line| **line != "portForwards:")
            .skip(1)
            .take_while(|line| line.starts_with(' '))
            .copied()
            .collect();

        assert_eq!(
            forwards,
            [
                "  - guestIP: \"127.0.0.1\"",
                "    proto: any",
                "    ignore: true",
                "  - guestIP: \"0.0.0.0\"",
                "    guestIPMustBeZero: false",
                "    proto: any",
                "    ignore: true",
            ]
        );
    }

    #[test]
    fn template_drops_new_outbound_connections_and_probes_the_policy() {
        assert!(BUNDLED_TEMPLATE.contains("type filter hook output priority 0; policy drop;"));
        assert!(BUNDLED_TEMPLATE.contains("type filter hook forward priority 0; policy drop;"));
        assert!(BUNDLED_TEMPLATE.contains("iptables -P OUTPUT DROP"));
        assert!(BUNDLED_TEMPLATE.contains("refusing to run without an egress policy"));
        assert!(has_line("  - mode: readiness"));
        assert!(BUNDLED_TEMPLATE.contains("nft list table inet luigi_egress"));
    }

    #[test]
    fn nested_off_expression_names_the_template_setting() {
        let setting = NESTED_OFF_EXPRESSION
            .trim_start_matches('.')
            .split(" = ")
            .next()
            .unwrap();

        assert!(has_line(&format!("{setting}: true")));
    }
}
