// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Volume selectors refer to the live APSB UUID, in display byte order.
use crate::{nx::NxSuperblock, object::Oid};

#[derive(Default, Clone, Copy, Debug)]
pub struct VolumeSelector {
    pub slot: Option<usize>,
    pub uuid: Option<[u8; 16]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LookupError<E> {
    NotFound,
    DuplicateUuid,
    Read(E),
}

pub fn parse_uuid(text: &[u8]) -> Option<[u8; 16]> {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    if text.len() != 36 {
        return None;
    }
    let mut out = [0; 16];
    let mut i = 0;
    for (n, byte) in out.iter_mut().enumerate() {
        if matches!(n, 4 | 6 | 8 | 10) {
            if text[i] != b'-' {
                return None;
            }
            i += 1;
        }
        *byte = (hex(text[i])? << 4) | hex(text[i + 1])?;
        i += 2;
    }
    (out != [0; 16]).then_some(out)
}

impl VolumeSelector {
    /// Read identities at one checkpoint. A slot constraint never masks a
    /// duplicated UUID elsewhere in the container. Without a UUID only the
    /// requested slot needs to be readable.
    pub fn resolve<E>(
        self,
        nx: &NxSuperblock,
        mut identity: impl FnMut(usize, Oid) -> Result<[u8; 16], E>,
    ) -> Result<(usize, Oid), LookupError<E>> {
        let Some(wanted) = self.uuid else {
            let slot = self.slot.unwrap_or(0);
            let oid = nx.fs_oid[..nx.volume_slots()]
                .get(slot)
                .map(|v| v.get())
                .filter(|&v| v != 0)
                .ok_or(LookupError::NotFound)?;
            identity(slot, oid).map_err(LookupError::Read)?;
            return Ok((slot, oid));
        };
        if wanted == [0; 16] {
            return Err(LookupError::NotFound);
        }
        let mut found = None;
        for (slot, oid) in nx.volumes() {
            if identity(slot, oid).map_err(LookupError::Read)? == wanted
                && found.replace((slot, oid)).is_some()
            {
                return Err(LookupError::DuplicateUuid);
            }
        }
        found
            .filter(|(s, _)| self.slot.is_none_or(|n| n == *s))
            .ok_or(LookupError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        le::{U32, U64},
        pod,
    };
    #[test]
    fn pin_is_unique_and_preserves_vacant_slots() {
        let mut nx = pod::get::<NxSuperblock>(&[0; 4096]).unwrap();
        nx.max_file_systems = U32::new(8);
        nx.fs_oid[0] = U64::new(12);
        nx.fs_oid[3] = U64::new(14);
        let uuid = parse_uuid(b"12345678-90ab-CDEF-1122-334455667788").unwrap();
        assert_eq!(&uuid[..4], &[0x12, 0x34, 0x56, 0x78]);
        let pin = VolumeSelector {
            uuid: Some(uuid),
            slot: None,
        };
        let identity = |_, id| Ok::<_, ()>(if id == 14 { uuid } else { [1; 16] });
        assert_eq!(pin.resolve(&nx, identity), Ok((3, 14)));
        assert_eq!(
            VolumeSelector {
                slot: Some(0),
                ..pin
            }
            .resolve(&nx, identity),
            Err(LookupError::NotFound)
        );
        assert_eq!(
            pin.resolve(&nx, |_, _| Ok::<_, ()>(uuid)),
            Err(LookupError::DuplicateUuid)
        );
        assert_eq!(
            pin.resolve(&nx, |_, id| if id == 12 { Ok(uuid) } else { Err(7) }),
            Err(LookupError::Read(7))
        );
        nx.fs_oid[3] = U64::new(0);
        nx.fs_oid[6] = U64::new(14);
        assert_eq!(pin.resolve(&nx, identity), Ok((6, 14)));
        assert_eq!(
            VolumeSelector {
                slot: Some(3),
                ..pin
            }
            .resolve(&nx, identity),
            Err(LookupError::NotFound)
        );
        assert!(parse_uuid(b"00000000-0000-0000-0000-000000000000").is_none());
        assert!(parse_uuid(b"1234567890ab-cdef-1122-3344-55667788").is_none());
    }
}
