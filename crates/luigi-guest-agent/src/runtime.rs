//! Guest agent runtime: command line, accept loop, PID 1 init logic and the loopback link
//! request (ADR-0054, ADR-0068 c).

pub mod agent_server;
pub mod command_line;
pub mod entry;
pub mod guest_init;
pub mod loopback_link;
pub mod memory_report;
pub mod model_launch;
