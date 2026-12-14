// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Async `tokio::io` frame reader and writer for self-framing single-segment
//! Cap'n Proto Stratum Local transports (Direct Framed TCP / Unix domain
//! sockets).

use std::io;
use std::time::Duration;
use std::vec::Vec;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::wire::{
    DecodeError, EncodeError, MAX_FRAME_SIZE, StratumMessage, decode_frame, encode_frame,
    parse_frame_len,
};

/// Initial heap buffer capacity for [`encode_frame_vec`].
const INITIAL_ENCODE_CAP: usize = 2048;

/// Write a complete encoded Cap'n Proto frame (as produced by
/// [`crate::encode_frame`]) to `writer` and flush.
///
/// # Errors
///
/// Propagates underlying `AsyncWrite` errors.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &[u8]) -> io::Result<()> {
    writer.write_all(frame).await?;
    writer.flush().await
}

/// Write a complete encoded Cap'n Proto frame to `writer` and flush within `timeout`.
///
/// # Errors
///
/// Returns `io::ErrorKind::TimedOut` if the write/flush exceeds `timeout`, or
/// propagates underlying `AsyncWrite` errors.
pub async fn write_frame_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(timeout, write_frame(writer, frame))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stratum-local: write timed out"))?
}

/// Encode a [`StratumMessage`] into a freshly allocated self-framed `Vec<u8>`,
/// growing the buffer up to [`MAX_FRAME_SIZE`] as needed.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidInput` if encoding fails or exceeds [`MAX_FRAME_SIZE`].
pub fn encode_frame_vec(msg: &StratumMessage<'_>) -> io::Result<Vec<u8>> {
    let mut cap = INITIAL_ENCODE_CAP;
    loop {
        let mut buf = std::vec![0u8; cap];
        match encode_frame(msg, &mut buf) {
            Ok(len) => {
                buf.truncate(len);
                return Ok(buf);
            }
            Err(EncodeError::BufferTooSmall) if cap < MAX_FRAME_SIZE => {
                cap = (cap * 2).min(MAX_FRAME_SIZE);
            }
            Err(err) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    std::format!("stratum-local: encode failed: {err:?}"),
                ));
            }
        }
    }
}

/// Decode a self-framed [`StratumMessage`] from `frame`, mapping [`DecodeError`]
/// to `io::ErrorKind::InvalidData`.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidData` on any Cap'n Proto wire framing or
/// schema violation.
pub fn decode_frame_io(frame: &[u8]) -> io::Result<StratumMessage<'_>> {
    decode_frame(frame).map_err(|err: DecodeError| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            std::format!("stratum-local: wire decode error: {err:?}"),
        )
    })
}

/// Cancellation-safe async frame reader for `tokio::io::AsyncRead` transports.
///
/// Stores partial header and body progress inside `self`, so
/// [`TokioFrameReader::read_frame`] may be safely used directly inside
/// `tokio::select!` without spawning a separate reader task or risking
/// mid-frame byte loss on cancellation.
#[derive(Debug)]
pub struct TokioFrameReader {
    buf: Vec<u8>,
    filled: usize,
    expected_len: Option<usize>,
    max_frame_size: usize,
}

impl TokioFrameReader {
    /// Create a new reader capped at `max_frame_size` (clamped to [`MAX_FRAME_SIZE`]).
    #[must_use]
    pub fn new(max_frame_size: usize) -> Self {
        Self {
            buf: std::vec![0u8; 8],
            filled: 0,
            expected_len: None,
            max_frame_size: max_frame_size.min(MAX_FRAME_SIZE),
        }
    }

    /// Clear any buffered partial frame state (e.g. after reconnecting).
    pub fn reset(&mut self) {
        self.filled = 0;
        self.expected_len = None;
    }

    /// Read the next complete self-framed Cap'n Proto message from `reader`.
    ///
    /// Returns `Ok(None)` on a clean EOF before any header bytes are read, or
    /// `Ok(Some(frame))` borrowing the complete frame bytes until the next call.
    ///
    /// # Cancellation Safety
    ///
    /// This method is cancellation-safe: dropping the returned future mid-header
    /// or mid-body preserves all bytes already read inside `self`, and the next
    /// call resumes from the exact offset.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::UnexpectedEof` on mid-frame EOF,
    /// `io::ErrorKind::InvalidData` on an invalid or oversized Word 0 stream
    /// header, or propagates underlying `AsyncRead` errors.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> io::Result<Option<&[u8]>> {
        loop {
            if let Some(total_len) = self.expected_len {
                if self.filled == total_len {
                    self.filled = 0;
                    self.expected_len = None;
                    return Ok(Some(&self.buf[..total_len]));
                }
                let n = reader.read(&mut self.buf[self.filled..total_len]).await?;
                if n == 0 {
                    self.reset();
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stratum-local: unexpected EOF in frame body",
                    ));
                }
                self.filled += n;
            } else {
                if self.buf.len() < 8 {
                    self.buf.resize(8, 0);
                }
                if self.filled < 8 {
                    let n = reader.read(&mut self.buf[self.filled..8]).await?;
                    if n == 0 {
                        if self.filled == 0 {
                            return Ok(None);
                        }
                        self.reset();
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "stratum-local: unexpected EOF in frame header",
                        ));
                    }
                    self.filled += n;
                }
                if self.filled == 8 {
                    let mut hdr = [0u8; 8];
                    hdr.copy_from_slice(&self.buf[..8]);
                    let Ok(total_len) = parse_frame_len(&hdr, self.max_frame_size) else {
                        self.reset();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "stratum-local: invalid Cap'n Proto stream header",
                        ));
                    };
                    if self.buf.len() < total_len {
                        self.buf.resize(total_len, 0);
                    }
                    self.expected_len = Some(total_len);
                }
            }
        }
    }
}
