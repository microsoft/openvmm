// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(windows)]
use socket2::Socket;
use std::mem::size_of;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::os::windows::io::AsRawSocket;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_TABLE;
use windows_sys::Win32::Networking::WinSock;
use windows_sys::Win32::Networking::WinSock::AF_INET6;
use windows_sys::Win32::Networking::WinSock::UDP_SEND_MSG_SIZE;

pub fn disable_connection_retries(sock: &Socket) -> Result<(), i32> {
    const TCP_INITIAL_RTO_UNSPECIFIED_RTT: u16 = 0xffff;
    const TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS: u8 = 0xfe;
    let rto_params = WinSock::TCP_INITIAL_RTO_PARAMETERS {
        Rtt: TCP_INITIAL_RTO_UNSPECIFIED_RTT,
        MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS,
    };

    let mut bytes_returned = 0;
    // SAFETY: `sock` is open for the duration of the call. The input buffer is
    // `rto_params` with its exact size, there is no output buffer, and with no
    // overlapped structure or completion routine the call completes
    // synchronously, writing only `bytes_returned`. WSAGetLastError has no
    // preconditions.
    unsafe {
        let result = WinSock::WSAIoctl(
            sock.as_raw_socket() as WinSock::SOCKET,
            WinSock::SIO_TCP_INITIAL_RTO,
            std::ptr::from_ref(&rto_params).cast::<core::ffi::c_void>(),
            size_of::<WinSock::TCP_INITIAL_RTO_PARAMETERS>() as u32,
            null_mut(),
            0,
            &mut bytes_returned,
            null_mut(),
            None,
        );
        if result == WinSock::SOCKET_ERROR {
            Err(WinSock::WSAGetLastError())
        } else {
            Ok(())
        }
    }
}

pal::delayload! {"Iphlpapi.dll" {
    fn GetUnicastIpAddressTable(
        family: u16,
        table: *mut *mut MIB_UNICASTIPADDRESS_TABLE,
    ) -> i32;

    fn FreeMibTable(
        memory: *const core::ffi::c_void,
    ) -> ();
}}

/// Checks whether the host has at least one non-link-local, non-loopback
/// IPv6 unicast address assigned.
pub fn host_has_ipv6_address() -> Result<bool, std::io::Error> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();

    // SAFETY: Calling delay-loaded GetUnicastIpAddressTable with a valid
    // output pointer, then walking the returned MIB table entries.
    // The table is freed with FreeMibTable after inspection.
    let result = unsafe { GetUnicastIpAddressTable(AF_INET6, &mut table) };
    if result as u32 != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(result));
    }
    let has_ipv6 = if !table.is_null() {
        // SAFETY: On success, `table` points to a table header followed by
        // `NumEntries` initialized rows in the same allocation, which stays
        // alive until FreeMibTable below. The row pointer is derived with
        // `&raw const` rather than through a reference to the declared
        // one-element array, so it covers every row.
        let entries = unsafe {
            std::slice::from_raw_parts(
                (&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
                (*table).NumEntries as usize,
            )
        };

        let found = entries.iter().any(|row| {
            // SAFETY: Accessing union fields of SOCKADDR_INET (Ipv6 variant)
            // and IN6_ADDR (Byte variant). We know these are IPv6 entries
            // because we queried with AF_INET6.
            let bytes = unsafe { row.Address.Ipv6.sin6_addr.u.Byte };
            let ipv6_addr = Ipv6Addr::from(bytes);
            super::is_routable_ipv6(&ipv6_addr)
        });

        // SAFETY: FreeMibTable frees the table allocated by
        // GetUnicastIpAddressTable.
        unsafe { FreeMibTable(table.cast()) };
        found
    } else {
        false
    };

    Ok(has_ipv6)
}

/// Configure the `UDP_SEND_MSG_SIZE` socket option on `socket`.
pub fn set_udp_gso_size(socket: &UdpSocket, size: u16) -> std::io::Result<()> {
    let raw = socket.as_raw_socket() as WinSock::SOCKET;
    let size_dword = size as u32;
    // SAFETY: setsockopt with a valid DWORD optval per MSDN documentation for
    // UDP_SEND_MSG_SIZE.
    let ret = unsafe {
        WinSock::setsockopt(
            raw,
            WinSock::IPPROTO_UDP,
            UDP_SEND_MSG_SIZE,
            std::ptr::from_ref(&size_dword).cast::<u8>(),
            size_of::<u32>() as i32,
        )
    };
    if ret == WinSock::SOCKET_ERROR {
        // WSAGetLastError is an alias for GetLastError, which this reads.
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Disables `WSAECONNRESET` errors on `recv_from` caused by ICMP Port
/// Unreachable responses to prior `send_to` calls.
pub fn disable_udp_connreset(socket: &UdpSocket) -> std::io::Result<()> {
    let enable: u32 = 0;
    let mut bytes_returned = 0;
    // SAFETY: Calling WSAIoctl with SIO_UDP_CONNRESET and a valid BOOL input
    // buffer per MSDN documentation.
    let ret = unsafe {
        WinSock::WSAIoctl(
            socket.as_raw_socket() as WinSock::SOCKET,
            WinSock::SIO_UDP_CONNRESET,
            std::ptr::from_ref(&enable).cast::<core::ffi::c_void>(),
            size_of::<u32>() as u32,
            null_mut(),
            0,
            &mut bytes_returned,
            null_mut(),
            None,
        )
    };
    if ret == WinSock::SOCKET_ERROR {
        return Err(std::io::Error::from_raw_os_error(
            // SAFETY: WSAGetLastError is safe to call after a socket error.
            unsafe { WinSock::WSAGetLastError() },
        ));
    }
    Ok(())
}

/// Returns `true` for per-datagram receive errors that do not invalidate the socket.
pub fn is_transient_udp_recv_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::Interrupted
    ) || err.raw_os_error() == Some(WinSock::WSAEMSGSIZE)
}

/// Send `data` to `dst` via `socket`.
pub fn send_to(
    socket: &UdpSocket,
    data: &[u8],
    dst: &SocketAddr,
    _: Option<u16>,
) -> std::io::Result<usize> {
    socket.send_to(data, *dst)
}
