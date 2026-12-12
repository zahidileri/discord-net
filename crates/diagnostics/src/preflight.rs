use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Preflight {
    pub build_target: String,
    pub elevated: Option<bool>,
    pub elevation_error: Option<String>,
    pub windivert: Vec<ArtifactCheck>,
}

#[derive(Debug, Serialize)]
pub struct ArtifactCheck {
    pub path: PathBuf,
    pub pe_machine: Option<String>,
    pub error: Option<String>,
}

pub fn inspect(windivert_dir: Option<&Path>) -> Preflight {
    let (elevated, elevation_error) = match elevation() {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error.to_string())),
    };
    let windivert = windivert_dir
        .into_iter()
        .flat_map(|dir| [dir.join("WinDivert.dll"), dir.join("WinDivert64.sys")])
        .map(check_artifact)
        .collect();

    Preflight {
        build_target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        elevated,
        elevation_error,
        windivert,
    }
}

fn check_artifact(path: PathBuf) -> ArtifactCheck {
    let (pe_machine, error) = match File::open(&path).and_then(read_pe_machine) {
        Ok(0x8664) => (Some("0x8664".to_owned()), None),
        Ok(machine) => (
            Some(format!("0x{machine:04x}")),
            Some("Expected an x64 PE image".to_owned()),
        ),
        Err(error) => (None, Some(error.to_string())),
    };
    ArtifactCheck {
        path,
        pe_machine,
        error,
    }
}

fn read_pe_machine(mut file: impl Read + Seek) -> io::Result<u16> {
    let mut dos = [0; 64];
    file.read_exact(&mut dos)?;
    let pe_offset = u32::from_le_bytes(dos[60..64].try_into().unwrap());
    if &dos[..2] != b"MZ" || pe_offset < 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid DOS header",
        ));
    }
    file.seek(SeekFrom::Start(u64::from(pe_offset)))?;
    let mut coff = [0; 24];
    file.read_exact(&mut coff)?;
    if &coff[..4] != b"PE\0\0" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid PE header",
        ));
    }
    Ok(u16::from_le_bytes([coff[4], coff[5]]))
}

#[cfg(windows)]
fn elevation() -> io::Result<bool> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = null_mut();
    let mut value = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut size = 0;
    // SAFETY: token is valid output storage. After a successful open, the handle is
    // queried into a correctly sized TOKEN_ELEVATION buffer and closed once.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = GetTokenInformation(
            token,
            TokenElevation,
            (&mut value as *mut TOKEN_ELEVATION).cast::<c_void>(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        let status = if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(value.TokenIsElevated != 0)
        };
        CloseHandle(token);
        status
    }
}

#[cfg(not(windows))]
fn elevation() -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Requires Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_machine_from_bounded_pe_header() {
        let mut bytes = [0; 88];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        assert_eq!(read_pe_machine(Cursor::new(bytes)).unwrap(), 0x8664);

        bytes[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            read_pe_machine(Cursor::new(bytes)).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
