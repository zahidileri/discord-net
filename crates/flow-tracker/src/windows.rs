use std::ffi::OsString;
use std::io;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;

use discord_net_windivert::FlowEvent;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    QueryFullProcessImageNameW, WaitForSingleObject,
};

use super::{FlowKey, ProcessIdentity, ProcessPolicy, TCP};

pub(super) fn identify_process(
    policy: &ProcessPolicy,
    event: &FlowEvent,
) -> Option<ProcessIdentity> {
    let process = Process::open(event.process_id)?;
    let creation_time_filetime = process.creation_time()?;
    if !precedes_event(creation_time_filetime, event.timestamp)? {
        return None;
    }
    let image_path = process.image_path()?;
    if !image_path.is_absolute() || !process.is_live() {
        return None;
    }
    let kind = policy.classify(&image_path);
    Some(ProcessIdentity {
        process_id: event.process_id,
        creation_time_filetime,
        kind,
        image: image_path.file_name()?.to_string_lossy().into_owned(),
    })
}

pub(super) fn is_live_owner(key: &FlowKey, identity: &ProcessIdentity) -> bool {
    let Some(process) = Process::open(identity.process_id) else {
        return false;
    };
    process.creation_time() == Some(identity.creation_time_filetime)
        && tcp_owner(key) == Some(identity.process_id)
        && process.is_live()
}

fn precedes_event(creation: u64, event_stamp: i64) -> Option<bool> {
    let mut before = 0;
    let mut after = 0;
    let mut frequency = 0;
    let mut wall = empty_filetime();
    // WinDivert timestamps and QueryPerformanceCounter use the same clock. Sample
    // wall time between two counter reads so we can reject imprecise conversions.
    unsafe {
        if QueryPerformanceFrequency(&mut frequency) == 0
            || frequency <= 0
            || QueryPerformanceCounter(&mut before) == 0
        {
            return None;
        }
        GetSystemTimePreciseAsFileTime(&mut wall);
        if QueryPerformanceCounter(&mut after) == 0 {
            return None;
        }
    }
    if event_stamp <= 0
        || event_stamp > before
        || after < before
        || after - before > frequency / 1_000
    {
        return None;
    }
    let elapsed_filetime =
        (i128::from(after) - i128::from(event_stamp)) * 10_000_000 / i128::from(frequency);
    // Treat near-simultaneous process creation and FLOW capture as uncertain.
    let earliest_event = i128::from(filetime(wall)) - elapsed_filetime - 10_000;
    Some(i128::from(creation) < earliest_event)
}

struct Process(HANDLE);

impl Process {
    fn open(pid: u32) -> Option<Self> {
        // Query rights and a zero-time wait are sufficient for identity and liveness.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        (!handle.is_null()).then_some(Self(handle))
    }

    fn creation_time(&self) -> Option<u64> {
        let mut creation = empty_filetime();
        let mut exit = empty_filetime();
        let mut kernel = empty_filetime();
        let mut user = empty_filetime();
        // All pointers refer to live FILETIME out parameters, and the handle is owned.
        let ok =
            unsafe { GetProcessTimes(self.0, &mut creation, &mut exit, &mut kernel, &mut user) };
        (ok != 0)
            .then(|| filetime(creation))
            .filter(|value| *value != 0)
    }

    fn image_path(&self) -> Option<PathBuf> {
        let mut buffer = vec![0_u16; 1_024];
        loop {
            let mut length = u32::try_from(buffer.len()).ok()?;
            // QueryFullProcessImageNameW writes at most `length` UTF-16 code units.
            let ok =
                unsafe { QueryFullProcessImageNameW(self.0, 0, buffer.as_mut_ptr(), &mut length) };
            if ok != 0 {
                return Some(PathBuf::from(OsString::from_wide(
                    buffer.get(..length as usize)?,
                )));
            }
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
                || buffer.len() == 32_768
            {
                return None;
            }
            buffer.resize(32_768, 0);
        }
    }

    fn is_live(&self) -> bool {
        // A process object is signaled when the process exits.
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // This handle was returned by OpenProcess and has a single owner.
        unsafe { CloseHandle(self.0) };
    }
}

fn empty_filetime() -> FILETIME {
    FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }
}

fn filetime(value: FILETIME) -> u64 {
    (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime)
}

fn tcp_owner(key: &FlowKey) -> Option<u32> {
    let mut owners = Vec::new();
    if key.local_ip.is_ipv4() && key.remote_ip.is_ipv4() {
        let table = TcpTable::read(AF_INET)?;
        // The table class and AF_INET specify an array of MIB_TCPROW_OWNER_PID.
        let rows = unsafe {
            table.rows::<MIB_TCPROW_OWNER_PID>(offset_of!(MIB_TCPTABLE_OWNER_PID, table))?
        };
        for row in rows {
            let row_key = FlowKey::new(
                IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())),
                tcp_port(row.dwLocalPort),
                tcp_port(row.dwRemotePort),
                TCP,
            );
            if row_key == *key && row.dwState == MIB_TCP_STATE_ESTAB as u32 {
                owners.push(row.dwOwningPid);
            }
        }
    }
    // IPv4-mapped rows can also occur in the IPv6 table. Scoped rows cannot be
    // safely attributed because the FLOW 5-tuple carries no scope ID.
    let table = TcpTable::read(AF_INET6)?;
    // The table class and AF_INET6 specify an array of MIB_TCP6ROW_OWNER_PID.
    let rows =
        unsafe { table.rows::<MIB_TCP6ROW_OWNER_PID>(offset_of!(MIB_TCP6TABLE_OWNER_PID, table))? };
    for row in rows {
        let row_key = FlowKey::new(
            IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
            tcp_port(row.dwLocalPort),
            tcp_port(row.dwRemotePort),
            TCP,
        );
        if row_key == *key && row.dwState == MIB_TCP_STATE_ESTAB as u32 {
            if row.dwLocalScopeId != 0 || row.dwRemoteScopeId != 0 {
                return None;
            }
            owners.push(row.dwOwningPid);
        }
    }
    match owners.as_slice() {
        [pid] if *pid != 0 => Some(*pid),
        _ => None,
    }
}

fn tcp_port(network_port: u32) -> u16 {
    u16::from_be(network_port as u16)
}

struct TcpTable {
    words: Vec<u32>,
    bytes: usize,
}

impl TcpTable {
    fn read(address_family: u16) -> Option<Self> {
        let mut bytes = 0;
        // The first call reports the required size without dereferencing pTcpTable.
        let status = unsafe {
            GetExtendedTcpTable(
                ptr::null_mut(),
                &mut bytes,
                0,
                address_family.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if status != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        // The table can grow between the size query and the retrieval call.
        for _ in 0..3 {
            const MAX_TABLE_SIZE: u32 = 16 * 1024 * 1024;
            if !(4..=MAX_TABLE_SIZE).contains(&bytes) {
                return None;
            }
            let mut words = vec![0_u32; (bytes as usize).div_ceil(size_of::<u32>())];
            // The backing allocation is DWORD-aligned and at least `bytes` long.
            let status = unsafe {
                GetExtendedTcpTable(
                    words.as_mut_ptr().cast(),
                    &mut bytes,
                    0,
                    address_family.into(),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if status == 0 && bytes as usize <= words.len() * size_of::<u32>() {
                return Some(Self {
                    words,
                    bytes: bytes as usize,
                });
            }
            if status != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
        }
        None
    }

    // The row type and its offset must match the table's address family and class.
    unsafe fn rows<R: Copy>(&self, offset: usize) -> Option<impl Iterator<Item = R> + '_> {
        let count = *self.words.first()? as usize;
        let end = count.checked_mul(size_of::<R>())?.checked_add(offset)?;
        if end > self.bytes {
            return None;
        }
        let base = self.words.as_ptr().cast::<u8>();
        Some((0..count).map(move |index| {
            // The size check bounds every read to the initialized buffer.
            unsafe {
                base.add(offset + index * size_of::<R>())
                    .cast::<R>()
                    .read_unaligned()
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn matches_live_ipv4_tcp_table_owner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let local = client.local_addr().unwrap();
        let remote = client.peer_addr().unwrap();
        let key = FlowKey::new(local.ip(), remote.ip(), local.port(), remote.port(), TCP);
        let process_id = std::process::id();
        let process = Process::open(process_id).unwrap();
        let identity = ProcessIdentity {
            process_id,
            creation_time_filetime: process.creation_time().unwrap(),
            kind: super::super::ProcessKind::Test,
            image: "test".into(),
        };
        assert!(is_live_owner(&key, &identity));
        let wrong_creation = ProcessIdentity {
            creation_time_filetime: identity.creation_time_filetime + 1,
            ..identity
        };
        assert!(!is_live_owner(&key, &wrong_creation));
    }
}
