use std::ffi::{CString, c_void};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::Arc;

use serde::Serialize;
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

const NETWORK: i32 = 0;
const FLOW: i32 = 2;
const REFLECT: i32 = 4;
const NO_INSTALL: u64 = 0x10;
const FLOW_ESTABLISHED: u32 = 1;
const FLOW_DELETED: u32 = 2;
const SNIFF: u64 = 1;
const RECV_ONLY: u64 = 4;
const SHUTDOWN_RECV: i32 = 1;
pub const ERROR_NO_DATA: i32 = 232;

#[repr(C)]
#[derive(Clone, Copy)]
struct RawFlow {
    endpoint_id: u64,
    parent_endpoint_id: u64,
    process_id: u32,
    local_addr: [u32; 4],
    remote_addr: [u32; 4],
    local_port: u16,
    remote_port: u16,
    protocol: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
union AddressData {
    flow: RawFlow,
    reserved: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    data: AddressData,
}

impl Default for Address {
    fn default() -> Self {
        Self {
            timestamp: 0,
            flags: 0,
            reserved: 0,
            data: AddressData { reserved: [0; 64] },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowEvent {
    pub timestamp: i64,
    pub established: bool,
    pub outbound: bool,
    pub loopback: bool,
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_ip: IpAddr,
    pub remote_ip: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

fn decode_flow(address: Address) -> io::Result<FlowEvent> {
    let event = (address.flags >> 8) & 0xff;
    if (address.flags & 0xff) != FLOW as u32 || !matches!(event, FLOW_ESTABLISHED | FLOW_DELETED) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unexpected FLOW event",
        ));
    }
    // SAFETY: the verified layer and event select the FLOW union member.
    let flow = unsafe { address.data.flow };
    Ok(FlowEvent {
        timestamp: address.timestamp,
        established: event == FLOW_ESTABLISHED,
        outbound: address.flags & (1 << 17) != 0,
        loopback: address.flags & (1 << 18) != 0,
        endpoint_id: flow.endpoint_id,
        parent_endpoint_id: flow.parent_endpoint_id,
        process_id: flow.process_id,
        local_ip: decode_ip(flow.local_addr),
        remote_ip: decode_ip(flow.remote_addr),
        local_port: flow.local_port,
        remote_port: flow.remote_port,
        protocol: flow.protocol,
    })
}

fn decode_ip(words: [u32; 4]) -> IpAddr {
    let address = words
        .into_iter()
        .rev()
        .fold(0u128, |address, word| (address << 32) | u128::from(word));
    IpAddr::V6(Ipv6Addr::from(address)).to_canonical()
}

struct Module(HMODULE);

// SAFETY: Windows module handles are process-wide. The owning Arc keeps the DLL
// loaded until every open driver handle and in-flight operation has returned.
unsafe impl Send for Module {}
unsafe impl Sync for Module {}

impl Drop for Module {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}

struct Api {
    open: OpenFn,
    close: CloseFn,
    shutdown: ShutdownFn,
    recv: RecvFn,
    send: SendFn,
    get_param: GetParamFn,
    checksums: ChecksumsFn,
    _module: Module,
}

type OpenFn = unsafe extern "C" fn(*const u8, i32, i16, u64) -> HANDLE;
type CloseFn = unsafe extern "C" fn(HANDLE) -> i32;
type ShutdownFn = unsafe extern "C" fn(HANDLE, i32) -> i32;
type RecvFn = unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(HANDLE, *const c_void, u32, *mut u32, *const Address) -> i32;
type GetParamFn = unsafe extern "C" fn(HANDLE, i32, *mut u64) -> i32;
type ChecksumsFn = unsafe extern "C" fn(*mut c_void, u32, *mut Address, u64) -> i32;

pub struct Driver(Arc<Api>);

impl Driver {
    pub fn load(directory: &Path) -> io::Result<Self> {
        let directory = directory.canonicalize()?;
        let path = directory.join("WinDivert.dll");
        verify_release_file(
            &path,
            "6110BFA44667405179C3E15E12AF1B62037E447ED59B054B19042032995E6C7E",
        )?;
        verify_release_file(
            &directory.join("WinDivert64.sys"),
            "E69B5BA3F0CD6CFB2983E442636E7F0B342B61B15264B0328317D4559C82CF50",
        )?;
        let mut path = path.as_os_str().encode_wide().collect::<Vec<_>>();
        if path.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        path.push(0);
        // The top-level DLL is explicit. Transitive imports resolve from System32.
        let raw =
            unsafe { LoadLibraryExW(path.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let module = Module(raw);

        macro_rules! export {
            ($name:literal, $signature:ty) => {{
                let symbol = unsafe { GetProcAddress(module.0, concat!($name, "\0").as_ptr()) }
                    .ok_or_else(|| {
                        io::Error::other(concat!("Missing WinDivert export: ", $name))
                    })?;
                // SAFETY: declarations match the x64 WinDivert 2.2 C header.
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(symbol)
                }
            }};
        }
        Ok(Self(Arc::new(Api {
            open: export!("WinDivertOpen", OpenFn),
            close: export!("WinDivertClose", CloseFn),
            shutdown: export!("WinDivertShutdown", ShutdownFn),
            recv: export!("WinDivertRecv", RecvFn),
            send: export!("WinDivertSend", SendFn),
            get_param: export!("WinDivertGetParam", GetParamFn),
            checksums: export!("WinDivertHelperCalcChecksums", ChecksumsFn),
            _module: module,
        })))
    }

    pub fn open_flow(&self) -> io::Result<FlowHandle> {
        self.open_filtered_flow("true")
    }

    pub fn open_filtered_flow(&self, filter: &str) -> io::Result<FlowHandle> {
        self.open(filter, FLOW, SNIFF | RECV_ONLY).map(FlowHandle)
    }

    pub fn open_network(&self, filter: &str) -> io::Result<NetworkHandle> {
        self.open(filter, NETWORK, 0).map(NetworkHandle)
    }

    /// Check for other WinDivert clients without installing a driver or
    /// inspecting packet data. REFLECT does not report other REFLECT handles.
    pub fn has_clients(&self) -> io::Result<bool> {
        let observer = self.open("true", REFLECT, SNIFF | RECV_ONLY | NO_INSTALL)?;
        std::thread::sleep(std::time::Duration::from_millis(250));
        observer.shutdown()?;
        let mut data = vec![0; 65535];
        match observer.recv(Some(&mut data)) {
            Ok(_) => Ok(true),
            Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn open(&self, filter: &str, layer: i32, flags: u64) -> io::Result<Handle> {
        let filter = CString::new(filter).map_err(|_| io::ErrorKind::InvalidInput)?;
        let raw = unsafe { (self.0.open)(filter.as_ptr().cast(), layer, 0, flags) };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = Handle {
            raw,
            api: self.0.clone(),
        };
        let version = (handle.param(3)?, handle.param(4)?);
        if version != (2, 2) {
            return Err(io::Error::other(format!(
                "Expected WinDivert 2.2, found {}.{}",
                version.0, version.1
            )));
        }
        Ok(handle)
    }
}

fn verify_release_file(path: &Path, expected: &str) -> io::Result<()> {
    use std::fmt::Write as _;
    use std::io::Read as _;

    // Both known release files are under 1 MiB. Read no more from a replaced file.
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(1_048_577)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WinDivert file exceeds the expected size",
        ));
    }
    let mut digest = [0; 32];
    // SAFETY: BCryptHash reads the input buffer and writes 32 bytes for SHA-256.
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            std::ptr::null(),
            0,
            bytes.as_ptr(),
            bytes.len() as u32,
            digest.as_mut_ptr(),
            digest.len() as u32,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "SHA-256 check failed (NTSTATUS {status:#x})"
        )));
    }
    let mut actual = String::with_capacity(64);
    for byte in digest {
        write!(actual, "{byte:02X}").unwrap();
    }
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} does not match the verified WinDivert package",
                path.display()
            ),
        ));
    }
    Ok(())
}

struct Handle {
    raw: HANDLE,
    api: Arc<Api>,
}

// SAFETY: WinDivert supports concurrent reads, sends, and shutdown. Drop closes
// the handle after all Rust borrows end, and the Arc retains the matching DLL.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    fn param(&self, parameter: i32) -> io::Result<u64> {
        let mut value = 0;
        check(unsafe { (self.api.get_param)(self.raw, parameter, &mut value) })?;
        Ok(value)
    }

    fn shutdown(&self) -> io::Result<()> {
        check(unsafe { (self.api.shutdown)(self.raw, SHUTDOWN_RECV) })
    }

    fn recv(&self, buffer: Option<&mut [u8]>) -> io::Result<(usize, Address)> {
        let mut address = Address::default();
        let mut len = 0;
        let (ptr, capacity) = match buffer {
            Some(buffer) => (buffer.as_mut_ptr().cast(), packet_len(buffer.len())?),
            None => (null_mut(), 0),
        };
        check(unsafe { (self.api.recv)(self.raw, ptr, capacity, &mut len, &mut address) })?;
        if len > capacity {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((len as usize, address))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { (self.api.close)(self.raw) };
    }
}

pub struct FlowHandle(Handle);

impl FlowHandle {
    pub fn recv(&self) -> io::Result<FlowEvent> {
        decode_flow(self.0.recv(None)?.1)
    }

    pub fn shutdown(&self) -> io::Result<()> {
        self.0.shutdown()
    }
}

pub struct NetworkHandle(Handle);

pub struct Capture<'a> {
    pub packet: &'a [u8],
    address: Address,
}

impl Capture<'_> {
    pub fn is_inbound(&self) -> bool {
        self.address.flags & (1 << 17) == 0
    }
    pub fn timestamp(&self) -> i64 {
        self.address.timestamp
    }
}

impl NetworkHandle {
    pub fn recv<'a>(&self, buffer: &'a mut [u8]) -> io::Result<Capture<'a>> {
        let (len, address) = self.0.recv(Some(buffer))?;
        Ok(Capture {
            packet: &buffer[..len],
            address,
        })
    }

    pub fn shutdown(&self) -> io::Result<()> {
        self.0.shutdown()
    }

    pub fn reinject(&self, capture: &Capture<'_>) -> io::Result<()> {
        self.send(capture.packet, &capture.address)
    }

    pub fn inject_probe(&self, capture: &Capture<'_>, packet: &mut [u8]) -> io::Result<()> {
        let mut address = capture.address;
        check(unsafe {
            (self.0.api.checksums)(
                packet.as_mut_ptr().cast(),
                packet_len(packet.len())?,
                &mut address,
                0,
            )
        })?;
        self.send(packet, &address)
    }

    pub fn inject_pair(
        &self,
        capture: &Capture<'_>,
        segments: &mut [Vec<u8>; 2],
    ) -> io::Result<()> {
        let mut addresses = [capture.address; 2];
        for (packet, address) in segments.iter_mut().zip(&mut addresses) {
            check(unsafe {
                (self.0.api.checksums)(
                    packet.as_mut_ptr().cast(),
                    packet_len(packet.len())?,
                    address,
                    0,
                )
            })?;
        }
        for (packet, address) in segments.iter().zip(&addresses) {
            self.send(packet, address)?;
        }
        Ok(())
    }

    fn send(&self, packet: &[u8], address: &Address) -> io::Result<()> {
        let len = packet_len(packet.len())?;
        let mut sent = 0;
        check(unsafe {
            (self.0.api.send)(self.0.raw, packet.as_ptr().cast(), len, &mut sent, address)
        })?;
        if sent != len {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

fn packet_len(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn check(value: i32) -> io::Result<()> {
    if value != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn matches_win_divert_2_2_x64_abi() {
        assert_eq!((size_of::<Address>(), align_of::<Address>()), (80, 8));
        assert_eq!(offset_of!(Address, data), 16);
        assert_eq!(size_of::<RawFlow>(), 64);
        assert_eq!(offset_of!(RawFlow, endpoint_id), 0);
        assert_eq!(offset_of!(RawFlow, parent_endpoint_id), 8);
        assert_eq!(offset_of!(RawFlow, process_id), 16);
        assert_eq!(offset_of!(RawFlow, local_addr), 20);
        assert_eq!(offset_of!(RawFlow, remote_addr), 36);
        assert_eq!(offset_of!(RawFlow, local_port), 52);
        assert_eq!(offset_of!(RawFlow, remote_port), 54);
        assert_eq!(offset_of!(RawFlow, protocol), 56);
    }

    #[test]
    fn reads_raw_flow_bitfields_and_mapped_addresses() {
        let mut bytes = [0u8; 80];
        bytes[0..8].copy_from_slice(&42i64.to_le_bytes());
        bytes[8..12].copy_from_slice(&(2u32 | (1 << 8) | (1 << 17)).to_le_bytes());
        bytes[16..24].copy_from_slice(&0xf1a0_7040_0302_0100u64.to_le_bytes());
        bytes[32..36].copy_from_slice(&123u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&0xc000_020au32.to_le_bytes());
        bytes[40..44].copy_from_slice(&0xffffu32.to_le_bytes());
        bytes[52..56].copy_from_slice(&0x0002_0001u32.to_le_bytes());
        bytes[64..68].copy_from_slice(&0x2001_0db8u32.to_le_bytes());
        bytes[68..70].copy_from_slice(&49500u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&443u16.to_le_bytes());
        bytes[72] = 6;
        let address = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<Address>()) };
        let flow = decode_flow(address).unwrap();
        assert!(flow.established && flow.outbound && !flow.loopback);
        assert_eq!(flow.endpoint_id, 0xf1a0_7040_0302_0100);
        assert_eq!(flow.process_id, 123);
        assert_eq!(flow.local_ip, "192.0.2.10".parse::<IpAddr>().unwrap());
        assert_eq!(flow.remote_ip, "2001:db8::2:1".parse::<IpAddr>().unwrap());
        assert_eq!(
            (flow.local_port, flow.remote_port, flow.protocol),
            (49500, 443, 6)
        );
    }
}
