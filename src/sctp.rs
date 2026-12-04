//! SCTP packet parsing (RFC 9260).

const COMMON_HEADER_LEN: usize = 12;
const CHUNK_HEADER_LEN: usize = 4;
const DATA_CHUNK_TYPE: u8 = 0;
/// DATA chunk fixed part: header, TSN, stream id, stream sequence, PPID.
const DATA_CHUNK_FIXED_LEN: usize = 16;
const CHUNK_ALIGNMENT: usize = 4;

/// Returns the source port, destination port and the user data of every DATA
/// chunk (RFC 9260 section 3.3.1) of an SCTP packet, in order.
///
/// Chunks are padded to 4 bytes (section 3.2). Parsing stops at the first
/// chunk whose length field is invalid or runs past the packet; chunks read
/// before that point are kept. Returns `None` if the packet is shorter than
/// the common header.
pub fn data_chunks(sctp_packet: &[u8]) -> Option<(u16, u16, Vec<Vec<u8>>)> {
    let header = sctp_packet.get(..COMMON_HEADER_LEN)?;
    let src = u16::from_be_bytes([header[0], header[1]]);
    let dst = u16::from_be_bytes([header[2], header[3]]);

    let mut chunks = Vec::new();
    let mut rest = &sctp_packet[COMMON_HEADER_LEN..];
    while rest.len() >= CHUNK_HEADER_LEN {
        let chunk_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if chunk_len < CHUNK_HEADER_LEN || chunk_len > rest.len() {
            break;
        }
        if rest[0] == DATA_CHUNK_TYPE && chunk_len >= DATA_CHUNK_FIXED_LEN {
            chunks.push(rest[DATA_CHUNK_FIXED_LEN..chunk_len].to_vec());
        }
        let padded = chunk_len.next_multiple_of(CHUNK_ALIGNMENT);
        rest = rest.get(padded..).unwrap_or(&[]);
    }
    Some((src, dst, chunks))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(chunks: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = vec![0x13, 0xc4, 0x0d, 0x3c, 0, 0, 0, 1, 0, 0, 0, 0];
        for (ty, body) in chunks {
            out.push(*ty);
            out.push(0x03);
            out.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
            out.extend_from_slice(body);
            out.resize(out.len() + (4 - body.len() % 4) % 4, 0);
        }
        out
    }

    fn data_body(user: &[u8]) -> Vec<u8> {
        let mut b = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 46];
        b.extend_from_slice(user);
        b
    }

    #[test]
    fn extracts_ports_and_padded_data_chunks() {
        let (a, b) = (data_body(b"abcde"), data_body(b"xy"));
        let pkt = packet(&[(0, &a), (3, &[0; 12]), (0, &b)]);
        let (src, dst, data) = data_chunks(&pkt).expect("parsed");
        assert_eq!((src, dst), (5060, 3388));
        assert_eq!(data, vec![b"abcde".to_vec(), b"xy".to_vec()]);
    }

    #[test]
    fn short_packet_is_none() {
        assert_eq!(data_chunks(&[0; 11]), None);
    }

    #[test]
    fn bad_chunk_length_stops_parsing() {
        let a = data_body(b"ok");
        let mut pkt = packet(&[(0, &a)]);
        pkt.extend_from_slice(&[0, 3, 0, 2, 0, 0, 0, 0]); // length below header
        let (_, _, data) = data_chunks(&pkt).expect("parsed");
        assert_eq!(data, vec![b"ok".to_vec()]);
    }

    #[test]
    fn truncated_chunk_is_dropped() {
        let a = data_body(b"hello");
        let mut pkt = packet(&[(0, &a)]);
        pkt.truncate(pkt.len() - 6);
        let (_, _, data) = data_chunks(&pkt).expect("parsed");
        assert!(data.is_empty());
    }
}
