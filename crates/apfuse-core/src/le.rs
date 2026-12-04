// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Little-endian integer newtypes.
//!
//! APFS stores every scalar little-endian. Wrapping the on-disk fields keeps
//! structures byte-identical to the layout on disk while making the byte-order
//! conversion explicit; on little-endian hosts every accessor compiles away.

use core::fmt;

macro_rules! le_int {
    ($name:ident, $prim:ty) => {
        #[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
        #[repr(transparent)]
        pub struct $name($prim);

        // Ordering compares the decoded values: the stored bytes are
        // little-endian and would sort wrongly on a big-endian host.
        impl PartialOrd for $name {
            #[inline]
            fn partial_cmp(&self, other: &Self) -> Option<::core::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for $name {
            #[inline]
            fn cmp(&self, other: &Self) -> ::core::cmp::Ordering {
                self.get().cmp(&other.get())
            }
        }

        impl $name {
            #[inline(always)]
            pub const fn new(v: $prim) -> Self {
                Self(v.to_le())
            }

            #[inline(always)]
            pub const fn get(self) -> $prim {
                <$prim>::from_le(self.0)
            }

            #[inline(always)]
            pub const fn set(&mut self, v: $prim) {
                self.0 = v.to_le();
            }

            /// The raw on-disk representation, byte order untouched.
            #[inline(always)]
            pub const fn raw(self) -> $prim {
                self.0
            }
        }

        impl From<$prim> for $name {
            #[inline(always)]
            fn from(v: $prim) -> Self {
                Self::new(v)
            }
        }

        impl From<$name> for $prim {
            #[inline(always)]
            fn from(v: $name) -> Self {
                v.get()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.get(), f)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.get(), f)
            }
        }

        impl fmt::LowerHex for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::LowerHex::fmt(&self.get(), f)
            }
        }
    };
}

le_int!(U16, u16);
le_int!(U32, u32);
le_int!(U64, u64);
le_int!(I32, i32);
le_int!(I64, i64);
