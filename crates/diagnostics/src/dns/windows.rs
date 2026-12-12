use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;

use hickory_proto::rr::RecordType;
use windows_sys::Win32::Foundation::{DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS};
use windows_sys::Win32::NetworkManagement::Dns::{
    DNS_QUERY_STANDARD, DNS_RECORDW, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_SOA,
    DNSREC_ADDITIONAL, DNSREC_ANSWER, DNSREC_AUTHORITY, DNSREC_SECTION, DnsFree, DnsFreeRecordList,
    DnsQuery_W,
};

use super::{DnsQueryReport, DnsRecord};

pub(super) fn query_system(
    qualified_host: &str,
    record_type: RecordType,
    report: &mut DnsQueryReport,
) {
    let name: Vec<u16> = qualified_host.encode_utf16().chain(Some(0)).collect();
    let mut result = ptr::null_mut();
    // DnsQuery_W reads a NUL-terminated UTF-16 string for the duration of this call.
    // The windows-sys binding uses the ANSI record pointer type for its out parameter.
    let status = unsafe {
        DnsQuery_W(
            name.as_ptr(),
            record_type.into(),
            DNS_QUERY_STANDARD,
            ptr::null_mut(),
            &mut result,
            ptr::null_mut(),
        )
    };
    let records = RecordList(result.cast::<DNS_RECORDW>());
    report.windows_status = Some(status);
    report.records = records.collect();
    if status != 0 && status != DNS_INFO_NO_RECORDS as u32 && status != DNS_ERROR_RCODE_NAME_ERROR {
        report.error = Some(io::Error::from_raw_os_error(status as i32).to_string());
    }
}

struct RecordList(*mut DNS_RECORDW);

impl RecordList {
    fn collect(&self) -> Vec<DnsRecord> {
        let mut records = Vec::new();
        let mut record = self.0;
        while !record.is_null() {
            // The Windows DNS API owns the linked list and chooses the active union field
            // according to wType. Read just that field, since records can have variable size.
            unsafe {
                let record_type = (*record).wType;
                let data = match record_type {
                    DNS_TYPE_A => {
                        Ipv4Addr::from((*record).Data.A.IpAddress.to_ne_bytes()).to_string()
                    }
                    DNS_TYPE_AAAA => {
                        Ipv6Addr::from((*record).Data.AAAA.Ip6Address.IP6Byte).to_string()
                    }
                    DNS_TYPE_CNAME => read_name((*record).Data.CNAME.pNameHost),
                    DNS_TYPE_SOA => {
                        let soa = (*record).Data.SOA;
                        format!(
                            "{} {} {} {} {} {} {}",
                            read_name(soa.pNamePrimaryServer),
                            read_name(soa.pNameAdministrator),
                            soa.dwSerialNo,
                            soa.dwRefresh,
                            soa.dwRetry,
                            soa.dwExpire,
                            soa.dwDefaultTtl,
                        )
                    }
                    _ => {
                        record = (*record).pNext;
                        continue;
                    }
                };
                let section = match (*record).Flags.DW & DNSREC_SECTION {
                    DNSREC_ANSWER => "answer",
                    DNSREC_AUTHORITY => "authority",
                    DNSREC_ADDITIONAL => "additional",
                    _ => "question",
                };
                records.push(DnsRecord {
                    name: read_name((*record).pName),
                    record_type: RecordType::from(record_type).to_string(),
                    ttl: (*record).dwTtl,
                    data,
                    section,
                });
                record = (*record).pNext;
            }
        }
        records
    }
}

impl Drop for RecordList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // The pointer is exclusively owned and came from DnsQuery_W.
            unsafe { DnsFree(self.0.cast(), DnsFreeRecordList) };
        }
    }
}

// The DNS API guarantees the name is either null or a NUL-terminated UTF-16 string
// valid for as long as its record list is alive.
unsafe fn read_name(name: *const u16) -> String {
    if name.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    let mut current = name;
    unsafe {
        while *current != 0 {
            units.push(*current);
            current = current.add(1);
        }
    }
    String::from_utf16_lossy(&units)
}
