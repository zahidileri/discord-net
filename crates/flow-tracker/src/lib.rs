use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use discord_net_windivert::{Driver, FlowEvent, FlowHandle};
use serde::Serialize;

#[cfg(windows)]
mod windows;

const MAX_TRACKED_TUPLES: usize = 32_768;
const TCP: u8 = 6;
const ERROR_NO_DATA: i32 = 232;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct FlowKey {
    local_ip: IpAddr,
    remote_ip: IpAddr,
    local_port: u16,
    remote_port: u16,
    protocol: u8,
}

impl FlowKey {
    pub fn new(
        local_ip: IpAddr,
        remote_ip: IpAddr,
        local_port: u16,
        remote_port: u16,
        protocol: u8,
    ) -> Self {
        Self {
            local_ip: local_ip.to_canonical(),
            remote_ip: remote_ip.to_canonical(),
            local_port,
            remote_port,
            protocol,
        }
    }

    fn from_event(event: &FlowEvent) -> Self {
        Self::new(
            event.local_ip,
            event.remote_ip,
            event.local_port,
            event.remote_port,
            event.protocol,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessKind {
    Discord,
    Updater,
    Test,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProcessIdentity {
    pub process_id: u32,
    pub creation_time_filetime: u64,
    pub kind: ProcessKind,
    pub image: String,
}

#[derive(Debug, Serialize)]
pub struct FlowObservation {
    pub key: FlowKey,
    pub timestamp: i64,
    pub established: bool,
    pub outbound: bool,
    pub loopback: bool,
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub process: Option<ProcessIdentity>,
    pub disposition: FlowDisposition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDisposition {
    Established,
    Deleted,
    Stale,
    Duplicate,
    Ambiguous,
    CapacityReached,
}

pub struct ProcessPolicy {
    discord_root: Option<PathBuf>,
    test_executable: Option<PathBuf>,
}

impl ProcessPolicy {
    pub fn new(discord_root: Option<&Path>, test_executable: Option<&Path>) -> io::Result<Self> {
        let default_root = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|directory| directory.join("Discord"));
        let discord_root = match (discord_root, default_root.as_deref()) {
            (Some(path), _) => Some(canonical_directory(path)?),
            (None, Some(path)) => match canonical_directory(path) {
                Ok(root) => Some(root),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            },
            (None, None) => None,
        };
        let test_executable = test_executable.map(canonical_test_executable).transpose()?;
        Ok(Self {
            discord_root,
            test_executable,
        })
    }

    fn classify(&self, image_path: &Path) -> ProcessKind {
        let image = image_path.file_name();
        let known_basename = image.is_some_and(|name| {
            name.eq_ignore_ascii_case("Discord.exe")
                || name.eq_ignore_ascii_case("Update.exe")
                || name.eq_ignore_ascii_case("updater_bootstrap.exe")
                || name.eq_ignore_ascii_case("updater_launcher.exe")
                || self.test_executable.is_some() && name.eq_ignore_ascii_case("curl.exe")
        });
        if !known_basename {
            return ProcessKind::Other;
        }
        let Ok(canonical) = image_path.canonicalize() else {
            return ProcessKind::Other;
        };
        self.classify_canonical(&canonical)
    }

    fn classify_canonical(&self, canonical: &Path) -> ProcessKind {
        if self.test_executable.as_deref() == Some(canonical) {
            return ProcessKind::Test;
        }
        let Some(relative) = self
            .discord_root
            .as_ref()
            .and_then(|root| canonical.strip_prefix(root).ok())
        else {
            return ProcessKind::Other;
        };
        // Stable Discord ships a root launcher and app-* or phoenix-* builds.
        // Only accept the exact executable at the expected directory depth.
        let Some(parent) = relative.parent() else {
            return ProcessKind::Other;
        };
        let root = parent.as_os_str().is_empty();
        if !root {
            let Some(directory) = parent.to_str() else {
                return ProcessKind::Other;
            };
            let Some(version) = directory
                .strip_prefix("app-")
                .or_else(|| directory.strip_prefix("phoenix-"))
            else {
                return ProcessKind::Other;
            };
            if !version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            {
                return ProcessKind::Other;
            }
        }
        let Some(name) = relative.file_name() else {
            return ProcessKind::Other;
        };
        if name.eq_ignore_ascii_case("Discord.exe") {
            ProcessKind::Discord
        } else if name.eq_ignore_ascii_case("updater_bootstrap.exe")
            || (root && name.eq_ignore_ascii_case("Update.exe"))
            || (!root && name.eq_ignore_ascii_case("updater_launcher.exe"))
        {
            ProcessKind::Updater
        } else {
            ProcessKind::Other
        }
    }
}

fn canonical_directory(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Discord directory path must be absolute",
        ));
    }
    let path = path.canonicalize()?;
    if !path.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a Discord directory",
        ));
    }
    Ok(path)
}

fn canonical_test_executable(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "curl path must be absolute",
        ));
    }
    let path = path.canonicalize()?;
    if !path.metadata()?.is_file()
        || !path
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("curl.exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a curl.exe file",
        ));
    }
    Ok(path)
}

pub struct FlowTracker {
    policy: ProcessPolicy,
    state: Mutex<FlowState>,
    changed: Condvar,
}

impl FlowTracker {
    pub fn new(policy: ProcessPolicy) -> Self {
        Self {
            policy,
            state: Mutex::new(FlowState::default()),
            changed: Condvar::new(),
        }
    }

    pub fn record(&self, event: &FlowEvent) -> FlowObservation {
        let process = event
            .established
            .then(|| identify_process(&self.policy, event))
            .flatten();
        let key = FlowKey::from_event(event);
        let (disposition, process) = self
            .state
            .lock()
            .map(|mut state| state.record(key, event, process.clone()))
            .unwrap_or((FlowDisposition::Ambiguous, None));
        self.changed.notify_all();
        FlowObservation {
            key,
            timestamp: event.timestamp,
            established: event.established,
            outbound: event.outbound,
            loopback: event.loopback,
            endpoint_id: event.endpoint_id,
            parent_endpoint_id: event.parent_endpoint_id,
            process_id: event.process_id,
            process,
            disposition,
        }
    }

    /// Resolve an outgoing packet against a prior FLOW event and the current TCP owner.
    /// An absent or uncertain match must be passed through.
    pub fn lookup(&self, key: &FlowKey, packet_timestamp: i64) -> Option<ProcessIdentity> {
        self.lookup_with_wait(key, packet_timestamp, Duration::ZERO)
    }

    /// Wait briefly for a previously captured FLOW event to reach the user-mode tracker.
    /// A late event timestamp, conflicting owner, or invalid process remains ineligible.
    pub fn lookup_with_wait(
        &self,
        key: &FlowKey,
        packet_timestamp: i64,
        timeout: Duration,
    ) -> Option<ProcessIdentity> {
        let state = self.state.lock().ok()?;
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |state| {
                !state.overflow && !state.entries.contains_key(key)
            })
            .ok()?;
        let (stamp, endpoint, identity) = state.candidate(key, packet_timestamp)?;
        drop(state);
        if !is_live_owner(key, &identity) {
            return None;
        }
        let current = self.state.lock().ok()?.candidate(key, packet_timestamp)?;
        (current == (stamp, endpoint, identity.clone())).then_some(identity)
    }

    pub fn is_active(&self, key: &FlowKey) -> bool {
        self.state
            .lock()
            .ok()
            .is_some_and(|s| s.entries.get(key).is_some_and(|e| e.active))
    }

    pub fn clear(&self) {
        if let Ok(mut state) = self.state.lock() {
            *state = FlowState::default();
        }
    }

    pub fn rejection_reason(&self, key: &FlowKey, stamp: i64) -> &'static str {
        let Ok(state) = self.state.lock() else {
            return "lock";
        };
        let Some(entry) = state.entries.get(key) else {
            return "absent";
        };
        if !entry.active {
            return "closed";
        }
        if entry.ambiguous {
            return "ambiguous";
        }
        if entry.endpoint == 0 {
            return "zero_endpoint";
        }
        if entry.process.is_none() {
            return "unknown_process";
        }
        if entry
            .process
            .as_ref()
            .is_some_and(|p| p.kind == ProcessKind::Other)
        {
            return "other";
        }
        if entry.stamp >= stamp {
            return "late";
        }
        if state.candidate(key, stamp).is_none() {
            return "policy";
        }
        "owner"
    }
}

#[derive(Default)]
struct FlowState {
    entries: HashMap<FlowKey, FlowEntry>,
    overflow: bool,
    retired_before: i64,
}

struct FlowEntry {
    stamp: i64,
    endpoint: u64,
    parent_endpoint: u64,
    pid: u32,
    active: bool,
    outbound: bool,
    loopback: bool,
    ambiguous: bool,
    process: Option<ProcessIdentity>,
}

impl FlowState {
    fn record(
        &mut self,
        key: FlowKey,
        event: &FlowEvent,
        process: Option<ProcessIdentity>,
    ) -> (FlowDisposition, Option<ProcessIdentity>) {
        if event.timestamp <= self.retired_before {
            return (FlowDisposition::Stale, process);
        }
        if self.entries.len() >= MAX_TRACKED_TUPLES && !self.entries.contains_key(&key) {
            // Retain a time floor for discarded tombstones so late events cannot revive them.
            self.entries.retain(|_, entry| {
                if !entry.active {
                    self.retired_before = self.retired_before.max(entry.stamp);
                }
                entry.active
            });
            if event.timestamp <= self.retired_before {
                return (FlowDisposition::Stale, process);
            }
        }
        if self.overflow
            || self.entries.len() >= MAX_TRACKED_TUPLES && !self.entries.contains_key(&key)
        {
            // Forgetting a deletion could authorize a late establishment. Disable all grants
            // once the tuple history can no longer be stored for this observation session.
            self.overflow = true;
            self.entries.clear();
            return (FlowDisposition::CapacityReached, process);
        }
        let previous = self.entries.get(&key);
        let mut process = process;
        let mut ambiguous = false;
        if let Some(previous) = previous {
            if event.timestamp < previous.stamp {
                return (FlowDisposition::Stale, process);
            }
            // Windows may report a second kernel endpoint for the same socket.
            // Never grant PID 4. Keep the application candidate subject to the
            // independent live TCP owner and creation-time checks on every use.
            if previous.active
                && !previous.ambiguous
                && previous.pid != 4
                && event.process_id == 4
                && event.endpoint_id != previous.endpoint
                && event.outbound
                && !event.loopback
                && event.established
                && previous
                    .process
                    .as_ref()
                    .is_some_and(|p| p.kind == ProcessKind::Discord)
            {
                return (FlowDisposition::Duplicate, None);
            }
            let same_endpoint = previous.endpoint == event.endpoint_id
                && previous.parent_endpoint == event.parent_endpoint_id
                && previous.pid == event.process_id
                && previous.outbound == event.outbound
                && previous.loopback == event.loopback;
            if event.timestamp == previous.stamp
                && same_endpoint
                && event.established == previous.active
            {
                return (FlowDisposition::Duplicate, previous.process.clone());
            }
            ambiguous = event.timestamp == previous.stamp || event.established && previous.active;
            if !event.established && same_endpoint {
                process = previous.process.clone();
            }
        }
        self.entries.insert(
            key,
            FlowEntry {
                stamp: event.timestamp,
                endpoint: event.endpoint_id,
                parent_endpoint: event.parent_endpoint_id,
                pid: event.process_id,
                active: event.established,
                outbound: event.outbound,
                loopback: event.loopback,
                ambiguous,
                process: process.clone(),
            },
        );
        let disposition = if ambiguous {
            FlowDisposition::Ambiguous
        } else if event.established {
            FlowDisposition::Established
        } else {
            FlowDisposition::Deleted
        };
        (disposition, process)
    }

    fn candidate(&self, key: &FlowKey, timestamp: i64) -> Option<(i64, u64, ProcessIdentity)> {
        let entry = self.entries.get(key)?;
        let identity = entry.process.as_ref()?;
        (key.protocol == TCP
            && entry.stamp > 0
            && entry.stamp < timestamp
            && entry.endpoint != 0
            && identity.process_id == entry.pid
            && entry.active
            && entry.outbound
            && !entry.loopback
            && !entry.ambiguous
            && identity.kind != ProcessKind::Other)
            .then(|| (entry.stamp, entry.endpoint, identity.clone()))
    }
}

#[cfg(windows)]
use windows::{identify_process, is_live_owner};

#[cfg(not(windows))]
fn identify_process(_: &ProcessPolicy, _: &FlowEvent) -> Option<ProcessIdentity> {
    None
}

#[cfg(not(windows))]
fn is_live_owner(_: &FlowKey, _: &ProcessIdentity) -> bool {
    false
}

pub fn observe(
    driver: &Driver,
    tracker: &FlowTracker,
    duration: Duration,
    on_event: impl FnMut(FlowObservation),
) -> io::Result<()> {
    let handle = driver.open_flow()?;
    observe_handle(&handle, tracker, duration, on_event)
}

pub fn observe_handle(
    handle: &FlowHandle,
    tracker: &FlowTracker,
    duration: Duration,
    mut on_event: impl FnMut(FlowObservation),
) -> io::Result<()> {
    let deadline = Instant::now().checked_add(duration).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "FLOW observation duration is out of range",
        )
    })?;
    let result = thread::scope(|scope| {
        let (stop, wait) = channel::<()>();
        let timer = scope.spawn(move || {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match wait.recv_timeout(remaining) {
                Err(RecvTimeoutError::Timeout) => handle.shutdown(),
                _ => Ok(()),
            }
        });
        let result = loop {
            if Instant::now() >= deadline {
                break Ok(());
            }
            match handle.recv() {
                Ok(event) if Instant::now() < deadline => on_event(tracker.record(&event)),
                Ok(_) => break Ok(()),
                Err(error)
                    if error.raw_os_error() == Some(ERROR_NO_DATA)
                        && Instant::now() >= deadline =>
                {
                    break Ok(());
                }
                Err(error) => break Err(error),
            }
        };
        let _ = stop.send(());
        result.and(timer.join().expect("FLOW timer panicked"))
    });
    tracker.clear();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(timestamp: i64, endpoint: u64, process_id: u32, established: bool) -> FlowEvent {
        FlowEvent {
            timestamp,
            endpoint_id: endpoint,
            parent_endpoint_id: 1,
            process_id,
            established,
            outbound: true,
            loopback: false,
            local_ip: "::ffff:192.0.2.10".parse().unwrap(),
            remote_ip: "::ffff:203.0.113.20".parse().unwrap(),
            local_port: 43210,
            remote_port: 443,
            protocol: TCP,
        }
    }

    fn identity(
        process_id: u32,
        creation_time_filetime: u64,
        kind: ProcessKind,
    ) -> ProcessIdentity {
        ProcessIdentity {
            process_id,
            creation_time_filetime,
            kind,
            image: "fixture.exe".into(),
        }
    }

    #[test]
    fn repeated_endpoint_ids_do_not_merge_distinct_tuples() {
        let first = event(10, u64::MAX - 12, 123, true);
        let mut second = event(20, first.endpoint_id, 456, true);
        second.local_port += 1;
        let key = FlowKey::from_event(&first);
        assert!(key.local_ip.is_ipv4() && key.remote_ip.is_ipv4());

        let mut state = FlowState::default();
        let discord = identity(first.process_id, 1, ProcessKind::Discord);
        let other = identity(second.process_id, 2, ProcessKind::Other);
        state.record(key, &first, Some(discord.clone()));
        state.record(FlowKey::from_event(&second), &second, Some(other));
        assert_eq!(
            state.candidate(&key, 21),
            Some((10, first.endpoint_id, discord))
        );
        assert!(state.candidate(&FlowKey::from_event(&second), 21).is_none());
    }

    #[test]
    fn delete_tombstone_rejects_late_establishment_and_reused_pid() {
        let mut state = FlowState::default();
        let first = event(10, 2, 123, true);
        let key = FlowKey::from_event(&first);
        let discord = identity(first.process_id, 1, ProcessKind::Discord);
        state.record(key, &event(20, 2, 123, false), None);
        let (disposition, _) = state.record(key, &first, Some(discord));
        assert_eq!(disposition, FlowDisposition::Stale);
        assert!(state.candidate(&key, 21).is_none());

        let reused = event(30, 3, 123, true);
        let other = identity(reused.process_id, 2, ProcessKind::Other);
        state.record(key, &reused, Some(other));
        assert!(state.candidate(&key, 31).is_none());
    }

    #[test]
    fn long_session_reclaims_closed_tuples_without_replaying_old_events() {
        let mut state = FlowState::default();
        for port in 1..=MAX_TRACKED_TUPLES {
            let mut deleted = event(port as i64, 2, 123, false);
            deleted.local_port = port as u16;
            state.record(FlowKey::from_event(&deleted), &deleted, None);
        }
        let mut next = event(MAX_TRACKED_TUPLES as i64 + 1, 3, 234, true);
        next.local_port = u16::MAX;
        let key = FlowKey::from_event(&next);
        let discord = identity(234, 2, ProcessKind::Discord);
        state.record(key, &next, Some(discord.clone()));
        assert_eq!(state.entries.len(), 1);
        assert!(state.candidate(&key, next.timestamp + 1).is_some());
        let mut late = event(7, 2, 234, true);
        late.local_port = 8;
        assert_eq!(
            state
                .record(FlowKey::from_event(&late), &late, Some(discord))
                .0,
            FlowDisposition::Stale
        );
    }

    #[test]
    fn kernel_overlap_preserves_only_existing_discord_candidate() {
        let first = event(10, 2, 123, true);
        let key = FlowKey::from_event(&first);
        let mut state = FlowState::default();
        let discord = identity(123, 1, ProcessKind::Discord);
        state.record(key, &first, Some(discord.clone()));
        let kernel = event(12, 3, 4, true);
        assert_eq!(
            state.record(key, &kernel, None).0,
            FlowDisposition::Duplicate
        );
        assert_eq!(state.candidate(&key, 11).unwrap().2, discord);
        state.record(key, &event(13, 2, 123, false), None);
        assert!(state.candidate(&key, 14).is_none());
        state.record(key, &event(15, 3, 4, true), None);
        assert!(state.candidate(&key, 16).is_none());
    }

    #[test]
    fn old_packet_and_overlapping_endpoint_are_not_attributed() {
        let mut state = FlowState::default();
        let first = event(10, 2, 123, true);
        let key = FlowKey::from_event(&first);
        let discord = identity(first.process_id, 1, ProcessKind::Discord);
        state.record(key, &first, Some(discord.clone()));
        assert!(state.candidate(&key, 9).is_none());
        assert!(state.candidate(&key, 10).is_none());
        assert!(state.candidate(&key, 11).is_some());
        let (disposition, _) = state.record(key, &event(11, 3, 123, true), Some(discord));
        assert_eq!(disposition, FlowDisposition::Ambiguous);
        assert!(state.candidate(&key, 12).is_none());
    }

    #[test]
    fn policy_requires_a_versioned_install_or_exact_test_path() {
        let root = PathBuf::from("Discord");
        let test = PathBuf::from("System32").join("curl.exe");
        let policy = ProcessPolicy {
            discord_root: Some(root.clone()),
            test_executable: Some(test.clone()),
        };
        assert_eq!(
            policy.classify_canonical(&root.join("app-1.0.9028").join("Discord.exe")),
            ProcessKind::Discord
        );
        assert_eq!(
            policy.classify_canonical(&root.join("Update.exe")),
            ProcessKind::Updater
        );
        for path in ["Discord.exe", "phoenix-2.0.101989/Discord.exe"] {
            assert_eq!(
                policy.classify_canonical(&root.join(path)),
                ProcessKind::Discord
            );
        }
        for path in [
            "updater_bootstrap.exe",
            "app-1.0.9275/updater_launcher.exe",
            "app-1.0.9275/updater_bootstrap.exe",
        ] {
            assert_eq!(
                policy.classify_canonical(&root.join(path)),
                ProcessKind::Updater
            );
        }
        assert_eq!(policy.classify_canonical(&test), ProcessKind::Test);
        for path in [
            PathBuf::from("ImposterDiscord")
                .join("app-1.0.9028")
                .join("Discord.exe"),
            root.join("app-fake").join("Discord.exe"),
            root.join("nested").join("Update.exe"),
            root.join("phoenix-2..1/Discord.exe"),
            root.join("phoenix-1.2.3/nested/Discord.exe"),
            root.join("app-1.2.3/Update.exe"),
            root.join("updater_launcher.exe"),
            root.join("other/updater_bootstrap.exe"),
            root.join("app-1.0.9275/discord_media.exe"),
            root.join("curl.exe"),
        ] {
            assert_eq!(policy.classify_canonical(&path), ProcessKind::Other);
        }
    }
}
