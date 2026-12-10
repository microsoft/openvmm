// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Parses /dev/kmsg and produces a stream of trace logging notifications to
//! send to the host.

use super::json_common::KmsgMessage;
use cvm_tracing::CVM_ALLOWED;
use futures::AsyncRead;
use futures::Stream;
use get_helpers::build_tracelogging_notification_buffer;
use get_protocol::LogFlags;
use get_protocol::LogLevel;
use get_protocol::LogType;
use get_protocol::TRACE_LOGGING_MESSAGE_MAX_SIZE;
use kmsg::KmsgParsedEntry;
use pal_async::driver::Driver;
use pal_async::pipe::PolledPipe;
use std::io::ErrorKind;
use std::io::Write;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use std::task::ready;

/// A stream of trace logging notifications from `/dev/kmsg`.
pub struct KmsgStream {
    pipe: PolledPipe,
    next_seq: u64,
    missed_entries: u64,
}

impl KmsgStream {
    /// Opens `/dev/kmsg`.
    pub fn new(driver: &(impl Driver + ?Sized)) -> std::io::Result<Self> {
        let kmsg = fs_err::File::open("/dev/kmsg")?;

        let kmsg_stream = KmsgStream {
            pipe: PolledPipe::new(driver, kmsg)?,
            next_seq: 0,
            missed_entries: 0,
        };
        Ok(kmsg_stream)
    }
}

#[derive(serde::Serialize)]
struct Fields<'a> {
    #[serde(with = "serde_helpers::as_string")]
    message: kmsg::EncodedMessage<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    missed_entries: Option<NonZeroU64>,
}

struct SaturatingWriter<'a>(&'a mut [u8]);

impl Write for SaturatingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf).map(|_| buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Stream for KmsgStream {
    type Item = Vec<u8>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        const KMSG_ENTRY_MAX_SIZE: usize = 2048;
        let mut buf = [0; KMSG_ENTRY_MAX_SIZE];
        let item = loop {
            match ready!(Pin::new(&mut self.pipe).poll_read(cx, &mut buf)) {
                Ok(n) => {
                    let entry = KmsgParsedEntry::new(&buf[..n]).unwrap();
                    self.missed_entries += entry.seq - self.next_seq;
                    self.next_seq = entry.seq + 1;

                    let (target, klevel, message) = match entry.facility {
                        kmsg_defs::UNDERHILL_KMSG_FACILITY => {
                            // Don't re-log messages from Underhill itself.
                            continue;
                        }
                        kmsg_defs::UNDERHILL_INIT_KMSG_FACILITY => {
                            // Don't log debug init messages.
                            // TODO: Support configuring this dynamically.
                            if entry.level > kmsg_defs::LOGLEVEL_NOTICE {
                                continue;
                            }
                            // Use a separate target for the init process messages.
                            ("underhill_init", entry.level, entry.message)
                        }
                        kmsg_defs::KERNEL_FACILITY
                            if entry
                                .message
                                .as_raw()
                                .starts_with(kmsg_defs::TTYPRINK_PREFIX) =>
                        {
                            // These are messages written to /dev/ttyprintk.
                            // These should be panic messages from user-mode
                            // processes. Log them with an appropriate level
                            // (the kernel defaults to INFO for these) and a
                            // separate target.
                            (
                                "panic",
                                kmsg_defs::LOGLEVEL_CRIT,
                                // Skip the ttyprintk message prefix.
                                kmsg::EncodedMessage::new(
                                    &entry.message.as_raw()[kmsg_defs::TTYPRINK_PREFIX.len()..],
                                ),
                            )
                        }
                        _ => {
                            // Non-ttyprintk kernel messages and any other
                            // user-mode facilities are logged as is,
                            // but don't log too many.
                            // TODO: Support configuring this dynamically.
                            if entry.level > kmsg_defs::LOGLEVEL_NOTICE {
                                continue;
                            }
                            ("kmsg", entry.level, entry.message)
                        }
                    };

                    let level = match klevel {
                        kmsg_defs::LOGLEVEL_EMERG..=kmsg_defs::LOGLEVEL_CRIT => LogLevel::CRITICAL,
                        kmsg_defs::LOGLEVEL_ERR => LogLevel::ERROR,
                        kmsg_defs::LOGLEVEL_WARNING => LogLevel::WARNING,
                        kmsg_defs::LOGLEVEL_NOTICE => LogLevel::INFORMATION,
                        kmsg_defs::LOGLEVEL_INFO.. => LogLevel::VERBOSE,
                    };

                    let mut buffer = [0; TRACE_LOGGING_MESSAGE_MAX_SIZE];
                    let mut writer = SaturatingWriter(&mut buffer);
                    serde_json::to_writer(
                        &mut writer,
                        &KmsgMessage {
                            timestamp: entry.time,
                            level: klevel,
                            target,
                            fields: Fields {
                                message,
                                missed_entries: NonZeroU64::new(std::mem::take(
                                    &mut self.missed_entries,
                                )),
                            },
                        },
                    )
                    .unwrap();

                    let remaining = writer.0.len();
                    let json = &buffer[..buffer.len() - remaining];

                    let notification = build_tracelogging_notification_buffer(
                        LogType::EVENT,
                        level,
                        LogFlags::new().with_kmsg(true),
                        None,
                        None,
                        None,
                        None,
                        Some(target.as_bytes()),
                        None,
                        json,
                        (entry.time.as_nanos() / 100) as u64,
                    );

                    break notification;
                }
                Err(err) if err.kind() == ErrorKind::BrokenPipe => {
                    // An event was dropped. This will be reported on the next
                    // event.
                }
                Err(err) => {
                    tracing::error!(
                        CVM_ALLOWED,
                        error = &err as &dyn std::error::Error,
                        "failed to read from /dev/kmsg"
                    );
                    return Poll::Ready(None);
                }
            }
        };
        Poll::Ready(Some(item))
    }
}

#[cfg(test)]
mod tests {
    use super::SaturatingWriter;
    use std::io::Write;
    use test_with_tracing::test;

    #[test]
    fn saturating_writer_consumes_excess_without_overwriting_prefix() {
        for capacity in [0, 5] {
            let mut buf = [0; 5];
            let mut writer = SaturatingWriter(&mut buf[..capacity]);
            assert_eq!(writer.write(b"ab").unwrap(), 2);
            assert_eq!(writer.write(b"cdef").unwrap(), 4);
            assert_eq!(writer.write(b"gh").unwrap(), 2);
            writer.write_all(b"ij").unwrap();
            assert_eq!(&buf[..capacity], &b"abcdefghij"[..capacity]);
        }
    }
}
