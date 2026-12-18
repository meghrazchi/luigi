//! The route netlink request that brings up the loopback interface, and the check of the
//! kernel's answer (ADR-0068 c).
//!
//! A guest whose role listens on its own `127.0.0.1` needs `lo` up; the kernel starts it down.
//! PID 1 sends one `RTM_NEWLINK` request that sets `IFF_UP` on interface index 1 (`lo` is
//! always index 1) and asks for an acknowledgement. The request adds no device, address or
//! route. The guest binary owns the socket; this module only builds and checks the bytes, so
//! it is tested here without a kernel.

/// The interface index of `lo` in every Linux network namespace.
pub const LOOPBACK_INTERFACE_INDEX: i32 = 1;

/// The length of [`link_up_request`]: a 16-byte message header and a 16-byte `ifinfomsg`.
pub const LINK_UP_REQUEST_LEN: usize = 32;

/// `RTM_NEWLINK`, the route netlink message that changes a link.
const RTM_NEWLINK: u16 = 16;
/// `NLMSG_ERROR`, the kernel's answer (an error code of 0 is the acknowledgement).
const NLMSG_ERROR: u16 = 2;
/// `NLM_F_REQUEST | NLM_F_ACK`.
const REQUEST_WITH_ACK: u16 = 0x1 | 0x4;
/// `IFF_UP`.
const IFF_UP: u32 = 0x1;
/// The shortest acknowledgement: the header and the error code.
const ACK_MIN_LEN: usize = 20;

/// Why the kernel's answer to the link-up request is not a success.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::loopback_link::LinkAckError;
///
/// let refused = LinkAckError::Refused { errno: 1 };
/// assert!(refused.to_string().contains("errno 1"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LinkAckError {
    /// The kernel refused the request with this error number.
    #[error(
        "the kernel refused to bring up the loopback interface (errno {errno}); init must run as \
         root in the guest"
    )]
    Refused {
        /// The positive error number.
        errno: i32,
    },
    /// The answer is not an acknowledgement of the request.
    #[error(
        "the kernel's answer to the loopback request is not an acknowledgement; check the guest \
         kernel's netlink support"
    )]
    Malformed,
}

/// Returns the `RTM_NEWLINK` request that sets `IFF_UP` on `lo`, with the sequence number
/// `sequence`, in native byte order.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::loopback_link::{LINK_UP_REQUEST_LEN, link_up_request};
///
/// let request = link_up_request(7);
/// assert_eq!(request.len(), LINK_UP_REQUEST_LEN);
/// assert_eq!(request[..4], 32_u32.to_ne_bytes());
/// ```
#[must_use]
pub fn link_up_request(sequence: u32) -> [u8; LINK_UP_REQUEST_LEN] {
    let length = u32::try_from(LINK_UP_REQUEST_LEN).unwrap_or(u32::MAX);
    let mut request = [0_u8; LINK_UP_REQUEST_LEN];
    let fields: [&[u8]; 10] = [
        // nlmsghdr: length, type, flags, sequence, port id (0: the kernel).
        &length.to_ne_bytes(),
        &RTM_NEWLINK.to_ne_bytes(),
        &REQUEST_WITH_ACK.to_ne_bytes(),
        &sequence.to_ne_bytes(),
        &0_u32.to_ne_bytes(),
        // ifinfomsg: family AF_UNSPEC with its padding byte, device type 0, index, flags, change.
        &[0_u8, 0_u8],
        &0_u16.to_ne_bytes(),
        &LOOPBACK_INTERFACE_INDEX.to_ne_bytes(),
        &IFF_UP.to_ne_bytes(),
        &IFF_UP.to_ne_bytes(),
    ];
    for (slot, byte) in request.iter_mut().zip(fields.concat()) {
        *slot = byte;
    }
    request
}

/// Checks the kernel's answer to [`link_up_request`] with the same `sequence`.
///
/// # Errors
///
/// Returns [`LinkAckError::Refused`] when the kernel answered with an error code and
/// [`LinkAckError::Malformed`] when the answer is short, of another type or for another
/// sequence number.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::loopback_link::{LinkAckError, check_link_ack};
///
/// let mut ack = Vec::new();
/// ack.extend_from_slice(&36_u32.to_ne_bytes());
/// ack.extend_from_slice(&2_u16.to_ne_bytes());
/// ack.extend_from_slice(&0_u16.to_ne_bytes());
/// ack.extend_from_slice(&7_u32.to_ne_bytes());
/// ack.extend_from_slice(&0_u32.to_ne_bytes());
/// ack.extend_from_slice(&0_i32.to_ne_bytes());
/// assert_eq!(check_link_ack(&ack, 7), Ok(()));
/// assert_eq!(check_link_ack(&ack, 8), Err(LinkAckError::Malformed));
/// ```
pub fn check_link_ack(answer: &[u8], sequence: u32) -> Result<(), LinkAckError> {
    if answer.len() < ACK_MIN_LEN {
        return Err(LinkAckError::Malformed);
    }
    let message_type = answer
        .get(4..6)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_ne_bytes);
    let answered = answer
        .get(8..12)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_ne_bytes);
    let code = answer
        .get(16..20)
        .and_then(|bytes| bytes.try_into().ok())
        .map(i32::from_ne_bytes);
    match (message_type, answered, code) {
        (Some(NLMSG_ERROR), Some(number), Some(0)) if number == sequence => Ok(()),
        (Some(NLMSG_ERROR), Some(number), Some(negative)) if number == sequence && negative < 0 => {
            Err(LinkAckError::Refused {
                errno: negative.checked_neg().unwrap_or(i32::MAX),
            })
        }
        _ => Err(LinkAckError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(message_type: u16, sequence: u32, code: i32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&36_u32.to_ne_bytes());
        bytes.extend_from_slice(&message_type.to_ne_bytes());
        bytes.extend_from_slice(&0_u16.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0_u32.to_ne_bytes());
        bytes.extend_from_slice(&code.to_ne_bytes());
        // The kernel echoes the request header after the error code.
        bytes.extend_from_slice(&link_up_request(sequence)[..16]);
        bytes
    }

    #[test]
    fn link_up_request_sets_iff_up_on_interface_one_and_asks_for_an_ack() {
        let request = link_up_request(0x0102_0304);

        assert_eq!(request[0..4], 32_u32.to_ne_bytes());
        assert_eq!(request[4..6], 16_u16.to_ne_bytes());
        assert_eq!(request[6..8], 5_u16.to_ne_bytes());
        assert_eq!(request[8..12], 0x0102_0304_u32.to_ne_bytes());
        assert_eq!(request[12..16], [0; 4]);
        assert_eq!(request[16..20], [0; 4]);
        assert_eq!(request[20..24], 1_i32.to_ne_bytes());
        assert_eq!(request[24..28], 1_u32.to_ne_bytes());
        assert_eq!(request[28..32], 1_u32.to_ne_bytes());
    }

    #[test]
    fn check_link_ack_with_a_zero_error_code_succeeds() {
        assert_eq!(check_link_ack(&answer(2, 9, 0), 9), Ok(()));
    }

    #[test]
    fn check_link_ack_with_a_negative_error_code_returns_the_errno() {
        assert_eq!(
            check_link_ack(&answer(2, 9, -1), 9),
            Err(LinkAckError::Refused { errno: 1 })
        );
        assert_eq!(
            check_link_ack(&answer(2, 9, i32::MIN), 9),
            Err(LinkAckError::Refused { errno: i32::MAX })
        );
    }

    #[test]
    fn check_link_ack_with_a_wrong_type_sequence_code_or_length_is_malformed() {
        assert_eq!(
            check_link_ack(&answer(3, 9, 0), 9),
            Err(LinkAckError::Malformed)
        );
        assert_eq!(
            check_link_ack(&answer(2, 8, 0), 9),
            Err(LinkAckError::Malformed)
        );
        assert_eq!(
            check_link_ack(&answer(2, 8, -1), 9),
            Err(LinkAckError::Malformed)
        );
        assert_eq!(
            check_link_ack(&answer(2, 9, 5), 9),
            Err(LinkAckError::Malformed)
        );
        assert_eq!(
            check_link_ack(&answer(2, 9, 0)[..19], 9),
            Err(LinkAckError::Malformed)
        );
        assert_eq!(check_link_ack(&[], 9), Err(LinkAckError::Malformed));
    }

    #[test]
    fn link_ack_error_messages_say_what_to_check() {
        assert!(
            LinkAckError::Refused { errno: 1 }
                .to_string()
                .contains("root")
        );
        assert!(LinkAckError::Malformed.to_string().contains("netlink"));
    }
}
