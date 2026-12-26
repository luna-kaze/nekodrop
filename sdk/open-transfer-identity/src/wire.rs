// SPDX-License-Identifier: GPL-2.0-only
//! Blocking OTI/1 stream framing. The caller sets a whole-handshake deadline
//! and closes the connection on any error (including a partial read).
use crate::{Error, Presentation, MAX_CERT};
use std::io::{Read, Write};

// Distinct from the first byte of a presentation. A duplicate presentation
// must not count as the peer confirming our identity.
const READY: u8 = 2;

/// Read one presentation from a TLS plaintext stream. No record boundary or
/// out-of-band knowledge of the peer's certificate size is required.
pub fn read_presentation(mut input: impl Read) -> Result<Vec<u8>, Error> {
    let mut header = [0u8; 2 + 32 + 4];
    input
        .read_exact(&mut header[..2])
        .map_err(|_| Error::Transport)?;
    let fp_len = match &header[..2] {
        [1, 4] => 20,
        [1, 6] => 32,
        _ => return Err(Error::Version),
    };
    let end = 2 + fp_len + 4;
    input
        .read_exact(&mut header[2..end])
        .map_err(|_| Error::Transport)?;
    let len =
        u32::from_be_bytes(header[end - 4..end].try_into().map_err(|_| Error::Frame)?) as usize;
    if !(1..=MAX_CERT).contains(&len) {
        return Err(Error::Frame);
    }
    let mut frame = vec![0; end + len];
    frame[..end].copy_from_slice(&header[..end]);
    input
        .read_exact(&mut frame[end..])
        .map_err(|_| Error::Transport)?;
    Presentation::decode(&frame)?;
    Ok(frame)
}

/// Send only after validating the peer on this connection. This is not consent.
pub fn write_ready(mut output: impl Write) -> Result<(), Error> {
    output
        .write_all(&[READY])
        .and_then(|_| output.flush())
        .map_err(|_| Error::Transport)
}

pub fn read_ready(mut input: impl Read) -> Result<(), Error> {
    let mut byte = [0];
    input.read_exact(&mut byte).map_err(|_| Error::Transport)?;
    if byte != [READY] {
        return Err(Error::Frame);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Fingerprint;
    struct Fragmented<'a>(&'a [u8]);
    impl Read for Fragmented<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(1);
            self.0.read(&mut buf[..n])
        }
    }
    #[test]
    fn no_overread_across_coalesced_messages() {
        for fp in [Fingerprint::V4([0x11; 20]), Fingerprint::V6([0x33; 32])] {
            let frame = Presentation {
                device: fp,
                certificate: &[0xaa, 0xbb],
            }
            .encode()
            .unwrap();
            let mut bytes = frame.clone();
            write_ready(&mut bytes).unwrap();
            bytes.push(0x77);
            let mut input = Fragmented(&bytes);
            assert_eq!(read_presentation(&mut input).unwrap(), frame);
            assert_eq!(read_ready(&mut input), Ok(()));
            assert_eq!(input.0, &[0x77]);
            assert_eq!(read_ready(&frame[..]), Err(Error::Frame));
            for n in 0..frame.len() {
                assert!(read_presentation(&frame[..n]).is_err());
            }
        }
    }
    #[test]
    fn invalid_sizes_are_rejected_before_payload_io() {
        for length in [0u32, MAX_CERT as u32 + 1, u32::MAX] {
            let mut header = vec![1, 6];
            header.extend_from_slice(&[0; 32]);
            header.extend_from_slice(&length.to_be_bytes());
            assert_eq!(read_presentation(&header[..]), Err(Error::Frame));
        }
        assert_eq!(read_presentation(&[1, 5][..]), Err(Error::Version));
        assert_eq!(read_ready(&[][..]), Err(Error::Transport));
    }
}
