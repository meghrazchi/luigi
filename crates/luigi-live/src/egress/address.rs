//! Classification of resolved addresses (ADR-0061 e).
//!
//! Every address a host name resolves to is classified before the connector connects. IPv6 forms
//! that embed an IPv4 address (IPv4-mapped `::ffff:a.b.c.d`, IPv4-compatible `::a.b.c.d` and the
//! NAT64 prefix `64:ff9b::/96`) are classified by the embedded IPv4 address, so a private or
//! metadata address cannot hide behind an IPv6 spelling.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// The cloud metadata addresses, refused even when private networks are allowed.
///
/// `169.254.169.254` is used by AWS, Azure, Google Cloud and Oracle Cloud, `fd00:ec2::254` by
/// AWS over IPv6, and `100.100.100.200` by Alibaba Cloud.
pub const CLOUD_METADATA_ADDRESSES: [IpAddr; 3] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
];

/// What kind of destination an address is.
///
/// # Examples
///
/// ```
/// use luigi_live::egress::address::AddressClass;
///
/// assert!(AddressClass::Loopback.is_private_network());
/// assert!(AddressClass::CloudMetadata.is_never_allowed());
/// assert!(!AddressClass::Public.is_private_network());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressClass {
    /// A globally routable address.
    Public,
    /// `127.0.0.0/8` or `::1`.
    Loopback,
    /// `169.254.0.0/16` or `fe80::/10`.
    LinkLocal,
    /// IPv6 unique-local `fc00::/7`, or the deprecated site-local `fec0::/10`.
    UniqueLocal,
    /// An RFC 1918 range: `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`.
    PrivateRange,
    /// The shared address space `100.64.0.0/10` (carrier-grade NAT, RFC 6598).
    SharedAddressSpace,
    /// A cloud metadata service address (see [`CLOUD_METADATA_ADDRESSES`]).
    CloudMetadata,
    /// `0.0.0.0/8` or `::`. Connecting to it reaches the local host on some systems.
    Unspecified,
    /// `255.255.255.255`.
    Broadcast,
    /// `224.0.0.0/4` or `ff00::/8`.
    Multicast,
    /// The reserved range `240.0.0.0/4`.
    Reserved,
}

impl AddressClass {
    /// Returns `true` for classes the scope entry may allow with `private_network = true`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::egress::address::AddressClass;
    ///
    /// assert!(AddressClass::PrivateRange.is_private_network());
    /// assert!(!AddressClass::Multicast.is_private_network());
    /// ```
    #[must_use]
    pub const fn is_private_network(self) -> bool {
        matches!(
            self,
            Self::Loopback
                | Self::LinkLocal
                | Self::UniqueLocal
                | Self::PrivateRange
                | Self::SharedAddressSpace
        )
    }

    /// Returns `true` for classes that are refused whatever the scope entry says.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::egress::address::AddressClass;
    ///
    /// assert!(AddressClass::Unspecified.is_never_allowed());
    /// assert!(!AddressClass::Public.is_never_allowed());
    /// ```
    #[must_use]
    pub const fn is_never_allowed(self) -> bool {
        matches!(
            self,
            Self::CloudMetadata
                | Self::Unspecified
                | Self::Broadcast
                | Self::Multicast
                | Self::Reserved
        )
    }

    /// Returns the short name used in messages.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::egress::address::AddressClass;
    ///
    /// assert_eq!(AddressClass::CloudMetadata.name(), "cloud metadata");
    /// ```
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link-local",
            Self::UniqueLocal => "unique-local",
            Self::PrivateRange => "private (RFC 1918)",
            Self::SharedAddressSpace => "shared address space (100.64.0.0/10)",
            Self::CloudMetadata => "cloud metadata",
            Self::Unspecified => "unspecified",
            Self::Broadcast => "broadcast",
            Self::Multicast => "multicast",
            Self::Reserved => "reserved",
        }
    }
}

impl fmt::Display for AddressClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Classifies one resolved address.
///
/// # Examples
///
/// ```
/// use std::net::IpAddr;
/// use luigi_live::egress::address::{AddressClass, classify_address};
///
/// let metadata: IpAddr = "169.254.169.254".parse().unwrap();
/// assert_eq!(classify_address(metadata), AddressClass::CloudMetadata);
/// let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
/// assert_eq!(classify_address(mapped), AddressClass::PrivateRange);
/// let public: IpAddr = "93.184.215.14".parse().unwrap();
/// assert_eq!(classify_address(public), AddressClass::Public);
/// ```
#[must_use]
pub fn classify_address(address: IpAddr) -> AddressClass {
    if CLOUD_METADATA_ADDRESSES.contains(&address) {
        return AddressClass::CloudMetadata;
    }
    match address {
        IpAddr::V4(ipv4) => classify_ipv4(ipv4),
        IpAddr::V6(ipv6) => classify_ipv6(ipv6),
    }
}

const fn classify_ipv4(address: Ipv4Addr) -> AddressClass {
    let [first, second, ..] = address.octets();
    if first == 0 {
        AddressClass::Unspecified
    } else if address.is_broadcast() {
        AddressClass::Broadcast
    } else if address.is_loopback() {
        AddressClass::Loopback
    } else if address.is_link_local() {
        AddressClass::LinkLocal
    } else if address.is_private() {
        AddressClass::PrivateRange
    } else if first == 100 && (second & 0b1100_0000) == 64 {
        AddressClass::SharedAddressSpace
    } else if address.is_multicast() {
        AddressClass::Multicast
    } else if first >= 240 {
        AddressClass::Reserved
    } else {
        AddressClass::Public
    }
}

fn classify_ipv6(address: Ipv6Addr) -> AddressClass {
    if let Some(embedded) = embedded_ipv4(address) {
        return classify_address(IpAddr::V4(embedded));
    }
    let [first_segment, ..] = address.segments();
    if address.is_unspecified() {
        AddressClass::Unspecified
    } else if address.is_loopback() {
        AddressClass::Loopback
    } else if address.is_multicast() {
        AddressClass::Multicast
    } else if (first_segment & 0xffc0) == 0xfe80 {
        AddressClass::LinkLocal
    } else if (first_segment & 0xfe00) == 0xfc00 || (first_segment & 0xffc0) == 0xfec0 {
        AddressClass::UniqueLocal
    } else {
        AddressClass::Public
    }
}

/// Returns the IPv4 address embedded in an IPv4-mapped, IPv4-compatible or NAT64 address.
///
/// `::` and `::1` are IPv6 addresses in their own right and are not treated as embedded IPv4.
fn embedded_ipv4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return Some(mapped);
    }
    let segments = address.segments();
    let [prefix @ .., high, low] = segments;
    let is_compatible = prefix == [0; 6] && !address.is_unspecified() && !address.is_loopback();
    let is_nat64 = prefix == [0x0064, 0xff9b, 0, 0, 0, 0];
    (is_compatible || is_nat64).then(|| ipv4_from_segments(high, low))
}

const fn ipv4_from_segments(high: u16, low: u16) -> Ipv4Addr {
    let [first, second] = high.to_be_bytes();
    let [third, fourth] = low.to_be_bytes();
    Ipv4Addr::new(first, second, third, fourth)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn classify_text(text: &str) -> AddressClass {
        classify_address(text.parse().unwrap())
    }

    #[test]
    fn classify_address_for_each_ipv4_class_returns_expected_class() {
        let cases = [
            ("0.0.0.0", AddressClass::Unspecified),
            ("0.1.2.3", AddressClass::Unspecified),
            ("255.255.255.255", AddressClass::Broadcast),
            ("127.0.0.1", AddressClass::Loopback),
            ("127.200.0.9", AddressClass::Loopback),
            ("169.254.1.1", AddressClass::LinkLocal),
            ("10.1.2.3", AddressClass::PrivateRange),
            ("172.16.0.1", AddressClass::PrivateRange),
            ("172.31.255.255", AddressClass::PrivateRange),
            ("192.168.1.1", AddressClass::PrivateRange),
            ("100.64.0.1", AddressClass::SharedAddressSpace),
            ("100.127.255.254", AddressClass::SharedAddressSpace),
            ("100.63.255.255", AddressClass::Public),
            ("100.128.0.0", AddressClass::Public),
            ("224.0.0.1", AddressClass::Multicast),
            ("239.255.255.250", AddressClass::Multicast),
            ("240.0.0.1", AddressClass::Reserved),
            ("172.32.0.1", AddressClass::Public),
            ("8.8.8.8", AddressClass::Public),
        ];
        for (text, expected) in cases {
            assert_eq!(classify_text(text), expected, "{text}");
        }
    }

    #[test]
    fn classify_address_for_metadata_addresses_returns_cloud_metadata() {
        for text in [
            "169.254.169.254",
            "fd00:ec2::254",
            "100.100.100.200",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
        ] {
            assert_eq!(classify_text(text), AddressClass::CloudMetadata, "{text}");
        }
    }

    #[test]
    fn classify_address_for_each_ipv6_class_returns_expected_class() {
        let cases = [
            ("::", AddressClass::Unspecified),
            ("::1", AddressClass::Loopback),
            ("ff02::1", AddressClass::Multicast),
            ("fe80::1", AddressClass::LinkLocal),
            ("febf::1", AddressClass::LinkLocal),
            ("fc00::1", AddressClass::UniqueLocal),
            ("fd12:3456::1", AddressClass::UniqueLocal),
            ("fec0::1", AddressClass::UniqueLocal),
            ("2001:4860:4860::8888", AddressClass::Public),
            ("::ffff:127.0.0.1", AddressClass::Loopback),
            ("::ffff:10.0.0.1", AddressClass::PrivateRange),
            ("::10.0.0.1", AddressClass::PrivateRange),
            ("::0.0.0.2", AddressClass::Unspecified),
            ("64:ff9b::7f00:1", AddressClass::Loopback),
            ("64:ff9b::808:808", AddressClass::Public),
            ("64:ff9b:1::1", AddressClass::Public),
        ];
        for (text, expected) in cases {
            assert_eq!(classify_text(text), expected, "{text}");
        }
    }

    #[test]
    fn address_class_groups_when_checked_are_disjoint_and_named() {
        let all = [
            AddressClass::Public,
            AddressClass::Loopback,
            AddressClass::LinkLocal,
            AddressClass::UniqueLocal,
            AddressClass::PrivateRange,
            AddressClass::SharedAddressSpace,
            AddressClass::CloudMetadata,
            AddressClass::Unspecified,
            AddressClass::Broadcast,
            AddressClass::Multicast,
            AddressClass::Reserved,
        ];
        for class in all {
            assert!(!(class.is_private_network() && class.is_never_allowed()));
            assert_eq!(class.to_string(), class.name());
        }
    }

    proptest! {
        #[test]
        fn classify_address_for_mapped_ipv4_matches_plain_ipv4(raw in any::<u32>()) {
            let ipv4 = Ipv4Addr::from(raw);
            let mapped = IpAddr::V6(ipv4.to_ipv6_mapped());
            prop_assert_eq!(classify_address(mapped), classify_address(IpAddr::V4(ipv4)));
        }
    }
}
