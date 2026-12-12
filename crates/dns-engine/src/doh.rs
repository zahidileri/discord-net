use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinHttp::*;

use crate::{MAX_DNS_MESSAGE, UpstreamAnswer, remaining};

pub(crate) fn query(payload: &[u8], timeout: Duration) -> io::Result<UpstreamAnswer> {
    let deadline = Instant::now() + timeout;
    // SAFETY: WinHTTP takes null-terminated UTF-16 strings and copies its inputs.
    let session = Handle::new(unsafe {
        WinHttpOpen(
            wide("Discord Net DNS").as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            null(),
            null(),
            0,
        )
    })?;
    session.option(WINHTTP_OPTION_CONNECT_RETRIES, 1)?;
    session.option(
        WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
        WINHTTP_PROTOCOL_FLAG_HTTP2,
    )?;
    session.option(
        WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    )?;

    // SAFETY: The session remains open and the hostname string is valid for the call.
    let connection = Handle::new(unsafe {
        WinHttpConnect(session.0, wide("cloudflare-dns.com").as_ptr(), 443, 0)
    })?;
    // SAFETY: The connection and request strings remain valid for the call.
    let request = Handle::new(unsafe {
        WinHttpOpenRequest(
            connection.0,
            wide("POST").as_ptr(),
            wide("/dns-query").as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    })?;
    // Set only the resolution address so TLS still verifies the provider's hostname.
    let address = wide("1.1.1.1");
    // SAFETY: The UTF-16 buffer has the byte size declared here.
    check(unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_RESOLUTION_HOSTNAME,
            address.as_ptr().cast(),
            size_of_val(address.as_slice()) as u32,
        )
    })?;
    request.option(
        WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
    )?;
    request.option(
        WINHTTP_OPTION_DISABLE_FEATURE,
        WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION,
    )?;
    request.option(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, 16_384)?;
    request.set_timeouts(deadline)?;
    let headers =
        wide("Accept: application/dns-message\r\nContent-Type: application/dns-message\r\n");
    let size = u32::try_from(payload.len())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    // SAFETY: The header string and body stay alive through WinHttpReceiveResponse.
    check(unsafe {
        WinHttpSendRequest(
            request.0,
            headers.as_ptr(),
            u32::MAX,
            payload.as_ptr().cast(),
            size,
            size,
            0,
        )
    })?;
    request.set_timeouts(deadline)?;
    request.option(
        WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT,
        timeout_ms(deadline)?,
    )?;
    // SAFETY: The request is live and the reserved argument must be null.
    check(unsafe { WinHttpReceiveResponse(request.0, null_mut()) })?;

    let status = request
        .header(WINHTTP_QUERY_STATUS_CODE)?
        .ok_or_else(|| io::Error::other("DoH HTTP status missing"))?;
    if status != "200" {
        return Err(io::Error::other(format!("DoH HTTP status {status}")));
    }
    let media_type = request
        .header(WINHTTP_QUERY_CONTENT_TYPE)?
        .unwrap_or_default();
    if !media_type
        .split(';')
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/dns-message"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH response media type",
        ));
    }
    let age = request.header(WINHTTP_QUERY_AGE)?.map_or(Ok(0), |value| {
        value.trim().parse::<u32>().map_err(io::Error::other)
    })?;
    let cache_control = request
        .header(WINHTTP_QUERY_CACHE_CONTROL)?
        .unwrap_or_default();
    let mut cache_limit = u32::MAX;
    for directive in cache_control.split(',').map(str::trim) {
        if ["no-store", "no-cache"]
            .iter()
            .any(|flag| directive.eq_ignore_ascii_case(flag))
        {
            cache_limit = 0;
        }
        if let Some((name, value)) = directive.split_once('=')
            && name.trim().eq_ignore_ascii_case("max-age")
        {
            let maximum = value.trim().trim_matches('"').parse::<u32>().unwrap_or(0);
            cache_limit = cache_limit.min(maximum.saturating_sub(age));
        }
    }

    let mut wire = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        request.option(WINHTTP_OPTION_RECEIVE_TIMEOUT, timeout_ms(deadline)?)?;
        let mut count = 0;
        // SAFETY: The synchronous call receives writable buffers of the declared sizes.
        check(unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut count,
            )
        })?;
        if count == 0 {
            break;
        }
        let count = count as usize;
        if wire.len() + count > MAX_DNS_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH response too large",
            ));
        }
        wire.extend_from_slice(&chunk[..count]);
    }
    Ok(UpstreamAnswer {
        wire,
        age,
        cache_limit,
    })
}

struct Handle(*mut c_void);

impl Handle {
    fn new(handle: *mut c_void) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    fn option(&self, option: u32, value: u32) -> io::Result<()> {
        // SAFETY: All options used here take a DWORD, copied by WinHTTP.
        check(unsafe {
            WinHttpSetOption(
                self.0,
                option,
                (&raw const value).cast(),
                size_of::<u32>() as u32,
            )
        })
    }

    fn set_timeouts(&self, deadline: Instant) -> io::Result<()> {
        let ms = timeout_ms(deadline)? as i32;
        // SAFETY: The handle is live and the timeout values are positive.
        check(unsafe { WinHttpSetTimeouts(self.0, ms, ms, ms, ms) })
    }

    fn header(&self, kind: u32) -> io::Result<Option<String>> {
        let mut value = [0_u16; 1024];
        let mut bytes = size_of_val(&value) as u32;
        // SAFETY: The output buffer has the declared capacity in bytes.
        let result = unsafe {
            WinHttpQueryHeaders(
                self.0,
                kind,
                null(),
                value.as_mut_ptr().cast(),
                &mut bytes,
                null_mut(),
            )
        };
        if result == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_WINHTTP_HEADER_NOT_FOUND as i32) {
                return Ok(None);
            }
            return Err(error);
        }
        let len = (bytes as usize / size_of::<u16>()).min(value.len());
        String::from_utf16(&value[..len])
            .map(|value| Some(value.trim_end_matches('\0').to_owned()))
            .map_err(io::Error::other)
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: The non-null WinHTTP handle is uniquely owned.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn check(success: i32) -> io::Result<()> {
    if success == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn timeout_ms(deadline: Instant) -> io::Result<u32> {
    Ok(remaining(deadline)?.as_millis().clamp(1, i32::MAX as u128) as u32)
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}
