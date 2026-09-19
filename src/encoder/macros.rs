//! `macro_rules!` helpers for [`crate::encoder`].
//!
//! Each macro implements the `ToDer` / `Tagged` / `ToDerContentLen` trio for
//! one recurring LDAP shape, so the individual `impl` blocks in `encoder.rs`
//! only need to spell out what's actually specific to each RFC 4511 type.
//!
//! These macros are `pub(crate)` but not meant for use outside `encoder.rs`:
//! their bodies reference `ToDer`, `Tagged`, the local `ToDerContentLen` and
//! `StructToDer` traits, and `asn1_rs::{Class, Header, Length, OctetString,
//! Tag}` by bare name, relying on the *call site* already having them in
//! scope (`macro_rules!` does not hygienically resolve item paths the way it
//! does local bindings). `encoder.rs` imports all of them, which is the only
//! place these macros are invoked.

/// `OCTET STRING`-backed newtype wrapping a `Cow<str>`, e.g. `LdapString`,
/// `LdapDN`, `RelativeLdapDN`, `LdapOID`.
macro_rules! str_newtype_to_der {
    ( $x:ident ) => {
        impl ToDer for $x<'_> {
            fn to_der_len(&self) -> asn1_rs::Result<usize> {
                OctetString::new(self.0.as_bytes()).to_der_len()
            }

            fn write_der_header(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                OctetString::new(self.0.as_bytes()).write_der_header(writer)
            }

            fn write_der_content(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                OctetString::new(self.0.as_bytes()).write_der_content(writer)
            }
        }

        impl Tagged for $x<'_> {
            const TAG: Tag = Tag::OctetString;
        }

        impl ToDerContentLen for $x<'_> {
            const CONTENT_IS_CONSTRUCTED: bool = false;
            fn der_content_len(&self) -> asn1_rs::Result<usize> {
                Ok(self.0.len())
            }
        }
    };
}
pub(crate) use str_newtype_to_der;

/// `OCTET STRING`-backed newtype wrapping a `Cow<[u8]>`, e.g. `AttributeValue`,
/// `AssertionValue`.
macro_rules! u8_newtype_to_der_octet {
    ( $x:ident ) => {
        impl ToDer for $x<'_> {
            fn to_der_len(&self) -> asn1_rs::Result<usize> {
                OctetString::new(&self.0).to_der_len()
            }

            fn write_der_header(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                OctetString::new(&self.0).write_der_header(writer)
            }

            fn write_der_content(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                OctetString::new(&self.0).write_der_content(writer)
            }
        }

        impl Tagged for $x<'_> {
            const TAG: Tag = Tag::OctetString;
        }

        impl ToDerContentLen for $x<'_> {
            const CONTENT_IS_CONSTRUCTED: bool = false;
            fn der_content_len(&self) -> asn1_rs::Result<usize> {
                Ok(self.0.len())
            }
        }
    };
}
pub(crate) use u8_newtype_to_der_octet;

/// `u32`-backed `ENUMERATED` newtype, e.g. `ResultCode`, `SearchScope`,
/// `DerefAliases`, `Operation`.
macro_rules! u32_newtype_to_der_enumerated {
    ($x:ident) => {
        impl ToDerContentLen for $x {
            const CONTENT_IS_CONSTRUCTED: bool = false;
            fn der_content_len(&self) -> asn1_rs::Result<usize> {
                Ok(match self.0 {
                    0x0000_0000..=0x0000_007f => 1,
                    0x0000_0080..=0x0000_7fff => 2,
                    0x0000_8000..=0x007f_ffff => 3,
                    0x0080_0000..=0x7fff_ffff => 4,
                    0x8000_0000..=0xffff_ffff => 5,
                })
            }
        }

        impl ToDer for $x {
            fn to_der_len(&self) -> asn1_rs::Result<usize> {
                Ok(self.der_content_len()? + 2)
            }

            fn write_der_header(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                let header = Header::new(
                    Class::Universal,
                    false,
                    Self::TAG,
                    Length::Definite(self.der_content_len()?),
                );
                header.write_der_header(writer)
            }

            fn write_der_content(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                self.0.write_der_content(writer)
            }
        }
        impl Tagged for $x {
            const TAG: Tag = Tag::Enumerated;
        }
    };
}
pub(crate) use u32_newtype_to_der_enumerated;

/// `SEQUENCE`-shaped struct that implements the local `StructToDer` trait.
macro_rules! struct_to_der {
    ( $x:ident $(< $lt:lifetime >)? ) => {
        impl ToDer for $x$(< $lt >)? {
            fn to_der_len(&self) -> asn1_rs::Result<usize> {
                let content_len = self.struct_content_len()?;
                size_with_header(content_len)
            }

            fn write_der_header(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                let header = Header::new(
                    Self::CLASS,
                    true,
                    <Self as StructToDer>::TAG,
                    Length::Definite(self.struct_content_len()?));
                header.write_der_header(writer)
            }

            fn write_der_content(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                <Self as StructToDer>::write_struct_der_content(self, writer)
            }
        }

        impl Tagged for $x$(< $lt >)? {
            const TAG: Tag = <Self as StructToDer>::TAG;
        }

        impl ToDerContentLen for $x$(< $lt >)? {
            const CONTENT_IS_CONSTRUCTED: bool = true;
            fn der_content_len(&self) -> asn1_rs::Result<usize> {
                self.struct_content_len()
            }
        }
    };
}
pub(crate) use struct_to_der;

/// RFC 4511's `Attribute`/`PartialAttribute` shape: a `SEQUENCE` of an
/// attribute description followed by its values wrapped in a `SET`.
/// `Attribute` only differs from `PartialAttribute` in requiring at least one
/// value, which is a parser-side constraint and doesn't affect encoding.
macro_rules! attribute_like_to_der {
    ($x:ident) => {
        impl StructToDer for $x<'_> {
            const CLASS: Class = Class::Universal;
            const TAG: Tag = Tag::Sequence;

            fn struct_content_len(&self) -> asn1_rs::Result<usize> {
                let mut result = self.attr_type.to_der_len()?;
                let vals_len = self.attr_vals.iter().try_fold(0, sum_der_lens)?;
                result += size_with_header(vals_len)?;
                Ok(result)
            }

            fn write_struct_der_content(
                &self,
                writer: &mut dyn std::io::Write,
            ) -> asn1_rs::SerializeResult<usize> {
                let mut written = 0;
                written += self.attr_type.write_der(writer)?;

                let vals_len = self.attr_vals.iter().try_fold(0, sum_der_lens)?;
                let vals_header =
                    Header::new(Class::Universal, true, Tag::Set, Length::Definite(vals_len));
                written += vals_header.write_der_header(writer)?;
                for val in &self.attr_vals {
                    written += val.write_der(writer)?;
                }
                Ok(written)
            }
        }
        struct_to_der!($x<'_>);
    };
}
pub(crate) use attribute_like_to_der;
