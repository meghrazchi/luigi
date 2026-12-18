//! Hard wall-clock limit for one guest action (ADR-0054).
//!
//! Socket read timeouts limit each read, not a whole action: a guest that sends a few bytes
//! before every timeout could keep an action running for ever. The watchdog interrupts the
//! connection when the action's budget is spent, so every pending or later read ends at once
//! and the backend stops the guest. It works for any backend through [`SessionInterrupt`].

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
    time::Duration,
};

use super::{guest_transport::SessionInterrupt, step_error::StepError};

/// Closes a guest connection when an action outlives its budget.
#[derive(Debug)]
pub struct ActionWatchdog {
    finished: Sender<()>,
    fired: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

impl ActionWatchdog {
    /// Starts watching a connection for `budget`; `interrupt` ends it when the budget is spent.
    ///
    /// # Errors
    ///
    /// Returns [`StepError::Failed`] when the interrupt could not be made (for a socket: it could
    /// not be cloned), so the action never runs without a hard limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{os::unix::net::UnixStream, time::Duration};
    /// use luigi_sandbox::guest_session::{action_watchdog::ActionWatchdog, guest_transport::SessionInterrupt};
    /// let (host, _guest) = UnixStream::pair()?;
    /// let interrupt = host.try_clone().map(|stream| -> Box<dyn SessionInterrupt> { Box::new(stream) });
    /// let watchdog = ActionWatchdog::arm(interrupt, Duration::from_secs(5))?;
    /// assert!(!watchdog.disarm());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn arm(
        connection: io::Result<Box<dyn SessionInterrupt>>,
        budget: Duration,
    ) -> Result<Self, StepError> {
        let connection = connection.map_err(|error| {
            StepError::Failed(format!("could not arm the action time limit: {error}"))
        })?;
        let (finished, wait) = mpsc::channel::<()>();
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        let worker = std::thread::spawn(move || {
            if wait.recv_timeout(budget) == Err(RecvTimeoutError::Timeout) {
                flag.store(true, Ordering::SeqCst);
                connection.interrupt();
            }
        });
        Ok(Self {
            finished,
            fired,
            worker,
        })
    }

    /// Stops watching and returns true when the budget ran out (the connection was closed).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{os::unix::net::UnixStream, time::Duration};
    /// use luigi_sandbox::guest_session::{action_watchdog::ActionWatchdog, guest_transport::SessionInterrupt};
    /// let (host, _guest) = UnixStream::pair()?;
    /// let interrupt = host.try_clone().map(|stream| -> Box<dyn SessionInterrupt> { Box::new(stream) });
    /// let watchdog = ActionWatchdog::arm(interrupt, Duration::ZERO)?;
    /// std::thread::sleep(Duration::from_millis(50));
    /// assert!(watchdog.disarm());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn disarm(self) -> bool {
        let _stop = self.finished.send(());
        let _joined = self.worker.join();
        self.fired.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use std::time::Instant;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };

    use super::*;

    fn interrupt_of(stream: &UnixStream) -> io::Result<Box<dyn SessionInterrupt>> {
        stream
            .try_clone()
            .map(|clone| -> Box<dyn SessionInterrupt> { Box::new(clone) })
    }

    #[test]
    fn arm_when_clone_failed_returns_failed_step() {
        let error = ActionWatchdog::arm(Err(io::Error::other("no fds")), Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(
            error,
            StepError::Failed("could not arm the action time limit: no fds".to_owned())
        );
    }

    #[test]
    fn disarm_when_action_finished_in_time_reports_not_fired_and_keeps_connection() {
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        let watchdog = ActionWatchdog::arm(interrupt_of(&host), Duration::from_secs(5)).unwrap();
        assert!(!watchdog.disarm());
        guest.write_all(b"ok").unwrap();
        let mut buffer = [0_u8; 2];
        host.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"ok");
    }

    // Linux ends every read after `shutdown`; Darwin keeps delivering new bytes. Guests run on
    // Linux only (Firecracker now, gVisor in 2c-3), so the hard limit is checked there.
    #[cfg(target_os = "linux")]
    #[test]
    fn watchdog_when_guest_drips_bytes_closes_connection_at_the_budget() {
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        let dripper = std::thread::spawn(move || {
            // Sends one byte every 20 ms, well inside any per-read timeout, for up to 5 s.
            for _round in 0..250 {
                if guest.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let watchdog =
            ActionWatchdog::arm(interrupt_of(&host), Duration::from_millis(200)).unwrap();
        let mut sink = [0_u8; 1];
        while matches!(host.read(&mut sink), Ok(read) if read > 0) {}
        let fired = watchdog.disarm();
        dripper.join().unwrap();
        assert!(fired);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
