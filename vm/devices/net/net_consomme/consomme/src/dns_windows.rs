// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use smoltcp::wire::IpAddress;
use std::io;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::ptr::null_mut;
use thiserror::Error;
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_INCLUDE_ALL_INTERFACES;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_ANYCAST;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_FRIENDLY_NAME;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_MULTICAST;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_UNICAST;
use windows_sys::Win32::NetworkManagement::IpHelper::GetAdaptersAddresses;
use windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::Networking::WinSock::AF_INET6;
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::Networking::WinSock::SOCKADDR;
use windows_sys::Win32::Networking::WinSock::SOCKADDR_IN;
use windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6;
use windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS;

#[derive(Debug, Error)]
pub enum Error {
    #[error("failed to query adapter DNS addresses")]
    AdapterAddresses(#[source] io::Error),
}

pub fn nameservers() -> Result<Vec<IpAddress>, Error> {
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME
        | GAA_FLAG_INCLUDE_ALL_INTERFACES;

    let mut dns_servers = Vec::new();

    // Use spare capacity as an aligned byte buffer. The API writes a linked
    // list and its variable-sized data, not an array of Rust values.
    let mut addrs = Vec::<IP_ADAPTER_ADDRESSES_LH>::new();
    let mut addr_p = null_mut();
    let mut size = 0;
    loop {
        let mut required = size;
        // SAFETY: `addr_p` is null with size 0 or points to at least `size`
        // writable bytes in `addrs`, which is only resized between calls.
        let r = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.into(), flags, null_mut(), addr_p, &mut required)
        };
        match r {
            ERROR_SUCCESS => break,
            ERROR_BUFFER_OVERFLOW => {}
            err => {
                return Err(Error::AdapterAddresses(io::Error::from_raw_os_error(
                    err as i32,
                )));
            }
        }

        assert!(required > size);
        size = required;
        addrs.reserve_exact((size as usize).div_ceil(size_of::<IP_ADAPTER_ADDRESSES_LH>()));
        addr_p = addrs.as_mut_ptr();
    }

    // Walk the data structure, finding all DNS servers.
    while !addr_p.is_null() {
        // SAFETY: `addr_p` is the head or a `Next` link of the adapter list
        // that GetAdaptersAddresses wrote into `addrs`, which is not modified
        // or freed until the end of this function.
        let addr = unsafe { &*addr_p };
        let mut dns_p = addr.FirstDnsServerAddress;
        while !dns_p.is_null() {
            // SAFETY: `dns_p` is a link of this adapter's DNS server list,
            // which also lives in `addrs`.
            let dns = unsafe { &*dns_p };
            // SAFETY: `dns.Address` was filled in by GetAdaptersAddresses, so
            // its socket address pointer and length describe bytes in `addrs`.
            if let Some(ip) = unsafe { socket_address_to_ip(&dns.Address) } {
                dns_servers.push(ip);
            }
            dns_p = dns.Next;
        }
        addr_p = addr.Next;
    }

    Ok(dns_servers)
}

/// Extracts the IPv4 or IPv6 address from a `SOCKET_ADDRESS`, if it holds one.
///
/// # Safety
///
/// `addr.lpSockaddr` must be null or point to at least `addr.iSockaddrLength`
/// bytes that are valid for reads.
unsafe fn socket_address_to_ip(addr: &SOCKET_ADDRESS) -> Option<IpAddress> {
    let len = usize::try_from(addr.iSockaddrLength).ok()?;
    let sockaddr = addr.lpSockaddr.cast_const();
    if sockaddr.is_null() || len < size_of::<SOCKADDR>() {
        return None;
    }
    // SAFETY: the caller guarantees `len` readable bytes, which were checked to
    // cover a `SOCKADDR`; `read_unaligned` has no alignment requirement.
    let family = unsafe { sockaddr.read_unaligned() }.sa_family;
    if family == AF_INET && len >= size_of::<SOCKADDR_IN>() {
        // SAFETY: as above; `len` covers a `SOCKADDR_IN`.
        let sin = unsafe { sockaddr.cast::<SOCKADDR_IN>().read_unaligned() };
        // SAFETY: every variant of the `IN_ADDR` union is plain integer data.
        let s_addr = unsafe { sin.sin_addr.S_un.S_addr };
        Some(Ipv4Addr::from(u32::from_be(s_addr)).into())
    } else if family == AF_INET6 && len >= size_of::<SOCKADDR_IN6>() {
        // SAFETY: as above; `len` covers a `SOCKADDR_IN6`.
        let sin6 = unsafe { sockaddr.cast::<SOCKADDR_IN6>().read_unaligned() };
        // SAFETY: every variant of the `IN6_ADDR` union is plain integer data.
        let bytes = unsafe { sin6.sin6_addr.u.Byte };
        Some(Ipv6Addr::from_octets(bytes).into())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn convert(bytes: &mut [u8], len: i32) -> Option<IpAddress> {
        let addr = SOCKET_ADDRESS {
            lpSockaddr: bytes.as_mut_ptr().cast(),
            iSockaddrLength: len,
        };
        assert!(len <= bytes.len() as i32);
        // SAFETY: `lpSockaddr` points to `bytes`, which holds at least `len`
        // readable bytes.
        unsafe { socket_address_to_ip(&addr) }
    }

    #[test]
    fn socket_address_conversion() {
        // Offset by one byte to exercise unaligned reads.
        let mut v4 = vec![0; 1 + size_of::<SOCKADDR_IN>()];
        v4[1..3].copy_from_slice(&AF_INET.to_ne_bytes());
        v4[5..9].copy_from_slice(&[10, 1, 2, 3]);
        let len = size_of::<SOCKADDR_IN>() as i32;
        assert_eq!(
            convert(&mut v4[1..], len),
            Some(Ipv4Addr::new(10, 1, 2, 3).into())
        );
        assert_eq!(convert(&mut v4[1..], len - 1), None);

        let ip6 = Ipv6Addr::new(0xfd00, 1, 2, 3, 4, 5, 6, 7);
        let mut v6 = vec![0; size_of::<SOCKADDR_IN6>()];
        v6[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        v6[8..24].copy_from_slice(&ip6.octets());
        let len = size_of::<SOCKADDR_IN6>() as i32;
        assert_eq!(convert(&mut v6, len), Some(ip6.into()));
        assert_eq!(convert(&mut v6, len - 1), None);

        // Unknown family, negative length, and null pointer.
        v6[..2].copy_from_slice(&AF_UNSPEC.to_ne_bytes());
        assert_eq!(convert(&mut v6, len), None);
        assert_eq!(convert(&mut v6, -1), None);
        let null = SOCKET_ADDRESS {
            lpSockaddr: null_mut(),
            iSockaddrLength: len,
        };
        // SAFETY: a null `lpSockaddr` is allowed.
        assert_eq!(unsafe { socket_address_to_ip(&null) }, None);
    }
}
