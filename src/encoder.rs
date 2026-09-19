//! LDAP BER encoding (`ToDer`) for the protocol types defined in
//! [`crate::ldap`] and [`crate::filter`], per RFC 4511.
//!
//! # Example
//!
//! ```rust
//! use ldap_parser::ldap::{AuthenticationChoice, BindRequest, LdapDN};
//! use ldap_parser::{FromBer, ToDer};
//! use std::borrow::Cow;
//!
//! let req = BindRequest {
//!     version: 3,
//!     name: LdapDN(Cow::Borrowed("cn=admin,dc=example,dc=com")),
//!     authentication: AuthenticationChoice::Simple(Cow::Borrowed(b"password")),
//! };
//!
//! let encoded = req.to_der_vec().expect("encoding failed");
//! assert_eq!(encoded[0], 0x60); // [APPLICATION 0], constructed
//!
//! let (rem, decoded) = BindRequest::from_ber(&encoded).expect("parsing failed");
//! assert!(rem.is_empty());
//! assert_eq!(decoded, req);
//! ```
mod macros;

use std::cell::Cell;

use crate::filter::*;
use crate::ldap::*;
use asn1_rs::DynTagged;
use asn1_rs::Integer;
use asn1_rs::Length;
use asn1_rs::OctetString;
use asn1_rs::Tagged;
use asn1_rs::{Class, Header, Tag, ToDer};
use macros::{
    attribute_like_to_der, str_newtype_to_der, struct_to_der, u32_newtype_to_der_enumerated,
    u8_newtype_to_der_octet,
};

fn size_with_header(content_len: usize) -> asn1_rs::Result<usize> {
    if content_len <= 127 {
        Ok(2 + content_len)
    } else {
        let n = Length::Definite(content_len).to_der_len()?;
        Ok(1 + n + content_len)
    }
}

fn sum_der_lens<T: ToDer>(acc: usize, entry: &T) -> asn1_rs::Result<usize> {
    let entry_len = entry.to_der_len()?;
    Ok(acc + entry_len)
}

trait ToDerContentLen: ToDer {
    const CONTENT_IS_CONSTRUCTED: bool;
    fn der_content_len(&self) -> asn1_rs::Result<usize>;

    fn tagged_len(&self) -> asn1_rs::Result<usize> {
        self.to_der_len()
    }

    fn write_tagged(
        &self,
        writer: &mut dyn std::io::Write,
        class: Class,
        tag: Tag,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.write_tagged_header(writer, class, tag)?;
        written += self.write_der_content(writer)?;
        Ok(written)
    }

    fn write_tagged_header(
        &self,
        writer: &mut dyn std::io::Write,
        class: Class,
        tag: Tag,
    ) -> asn1_rs::SerializeResult<usize> {
        let header = Header::new(
            class,
            Self::CONTENT_IS_CONSTRUCTED,
            tag,
            Length::Definite(self.der_content_len()?),
        );
        header.write_der_header(writer)
    }
}

impl ToDerContentLen for OctetString<'_> {
    const CONTENT_IS_CONSTRUCTED: bool = false;

    fn der_content_len(&self) -> asn1_rs::Result<usize> {
        Ok(self.as_cow().len())
    }
}

impl ToDerContentLen for bool {
    const CONTENT_IS_CONSTRUCTED: bool = false;

    fn der_content_len(&self) -> asn1_rs::Result<usize> {
        Ok(1)
    }
}

// MessageID ::= INTEGER (0 ..  maxInt)
impl ToDerContentLen for MessageID {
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
impl ToDer for MessageID {
    fn to_der_len(&self) -> asn1_rs::Result<usize> {
        size_with_header(self.der_content_len()?)
    }

    fn write_der_header(&self, writer: &mut dyn std::io::Write) -> asn1_rs::SerializeResult<usize> {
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
        let int = Integer::from_u32(self.0);
        int.write_der_content(writer)
    }
}

impl Tagged for MessageID {
    const TAG: Tag = Tag::Integer;
}

// LDAPString ::= OCTET STRING -- UTF-8 encoded,
//                             -- [ISO10646] characters
str_newtype_to_der!(LdapString);

// LDAPDN ::= LDAPString -- Constrained to <distinguishedName>
//                       -- [RFC4514]
str_newtype_to_der!(LdapDN);

// RelativeLDAPDN ::= LDAPString -- Constrained to <name-component>
//                               -- [RFC4514]
str_newtype_to_der!(RelativeLdapDN);

// LDAPOID ::= OCTET STRING -- Constrained to <numericoid>
//                          -- [RFC4512]
str_newtype_to_der!(LdapOID);

// AttributeValue ::= OCTET STRING
u8_newtype_to_der_octet!(AttributeValue);

// ===== LDAP protocol operations (RFC 4511 Section 4) =====

trait StructToDer {
    const CLASS: Class;
    const TAG: Tag;

    fn struct_content_len(&self) -> asn1_rs::Result<usize>;
    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize>;
}

// LDAPResult ::= SEQUENCE {
//      resultCode         ENUMERATED {
//           success                      (0),
//           operationsError              (1),
//           protocolError                (2),
//           timeLimitExceeded            (3),
//           sizeLimitExceeded            (4),
//           compareFalse                 (5),
//           compareTrue                  (6),
//           authMethodNotSupported       (7),
//           strongerAuthRequired         (8),
//                -- 9 reserved --
//           referral                     (10),
//           adminLimitExceeded           (11),
//           unavailableCriticalExtension (12),
//           confidentialityRequired      (13),
//           saslBindInProgress           (14),
//           noSuchAttribute              (16),
//           undefinedAttributeType       (17),
//           inappropriateMatching        (18),
//           constraintViolation          (19),
//           attributeOrValueExists       (20),
//           invalidAttributeSyntax       (21),
//                -- 22-31 unused --
//           noSuchObject                 (32),
//           aliasProblem                 (33),
//           invalidDNSyntax              (34),
//                -- 35 reserved for undefined isLeaf --
//           aliasDereferencingProblem    (36),
//                -- 37-47 unused --
//           inappropriateAuthentication  (48),
//           invalidCredentials           (49),
//           insufficientAccessRights     (50),
//           busy                         (51),
//           unavailable                  (52),
//           unwillingToPerform           (53),
//           loopDetect                   (54),
//                -- 55-63 unused --
//           namingViolation              (64),
//           objectClassViolation         (65),
//           notAllowedOnNonLeaf          (66),
//           notAllowedOnRDN              (67),
//           entryAlreadyExists           (68),
//           objectClassModsProhibited    (69),
//                -- 70 reserved for CLDAP --
//           affectsMultipleDSAs          (71),
//                -- 72-79 unused --
//           other                        (80),
//           ...  },
//      matchedDN          LDAPDN,
//      diagnosticMessage  LDAPString,
//      referral           [3] Referral OPTIONAL }
u32_newtype_to_der_enumerated!(ResultCode);
impl StructToDer for LdapResult<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let code_len = self.result_code.to_der_len()?;
        let dn_len = self.matched_dn.to_der_len()?;
        let msg_len = self.diagnostic_message.to_der_len()?;
        // LdapResult doesn't model the optional `referral` field yet (see ldap.rs),
        // matching the parser's existing limitation; nothing to encode for it here.
        Ok(code_len + dn_len + msg_len)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.result_code.write_der(writer)?;
        written += self.matched_dn.write_der(writer)?;
        written += self.diagnostic_message.write_der(writer)?;
        Ok(written)
    }
}
struct_to_der!(LdapResult<'_>);

// LDAPMessage ::= SEQUENCE {
//      messageID       MessageID,
//      protocolOp      CHOICE {
//           bindRequest           BindRequest,
//           bindResponse          BindResponse,
//           unbindRequest         UnbindRequest,
//           searchRequest         SearchRequest,
//           searchResEntry        SearchResultEntry,
//           searchResDone         SearchResultDone,
//           searchResRef          SearchResultReference,
//           modifyRequest         ModifyRequest,
//           modifyResponse        ModifyResponse,
//           addRequest            AddRequest,
//           addResponse           AddResponse,
//           delRequest            DelRequest,
//           delResponse           DelResponse,
//           modDNRequest          ModifyDNRequest,
//           modDNResponse         ModifyDNResponse,
//           compareRequest        CompareRequest,
//           compareResponse       CompareResponse,
//           abandonRequest        AbandonRequest,
//           extendedReq           ExtendedRequest,
//           extendedResp          ExtendedResponse,
//           ...,
//           intermediateResponse  IntermediateResponse },
//      controls       [0] Controls OPTIONAL }

impl StructToDer for LdapMessage<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let message_id_len = self.message_id.to_der_len()?;
        let protocol_op_len = self.protocol_op.to_der_len()?;
        let controls_len = if let Some(controls) = &self.controls {
            let controls_content_len = controls.iter().try_fold(0, sum_der_lens)?;
            size_with_header(controls_content_len)?
        } else {
            0
        };
        Ok(message_id_len + protocol_op_len + controls_len)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.message_id.write_der(writer)?;
        written += self.protocol_op.write_der(writer)?;
        if let Some(controls) = &self.controls {
            let controls_content_len = controls.iter().try_fold(0, sum_der_lens)?;
            let controls_header = Header::new(
                Class::ContextSpecific,
                true,
                Tag(0),
                Length::Definite(controls_content_len),
            );
            written += controls_header.write_der(writer)?;

            for control in controls {
                written += control.write_der(writer)?;
            }
        }
        Ok(written)
    }
}
struct_to_der!(LdapMessage<'_>);

impl ToDer for ProtocolOp<'_> {
    fn to_der_len(&self) -> asn1_rs::Result<usize> {
        match self {
            Self::BindRequest(bind_request) => bind_request.to_der_len(),
            Self::BindResponse(bind_response) => bind_response.to_der_len(),
            Self::SearchRequest(search_request) => search_request.to_der_len(),
            Self::SearchResultEntry(search_result_entry) => search_result_entry.to_der_len(),
            Self::SearchResultReference(ldap_strings) => ldap_strings.to_der_len(),
            Self::ModifyRequest(modify_request) => modify_request.to_der_len(),
            Self::AddRequest(add_request) => add_request.to_der_len(),
            Self::ModDnRequest(mod_dn_request) => mod_dn_request.to_der_len(),
            Self::CompareRequest(compare_request) => compare_request.to_der_len(),
            Self::ExtendedRequest(extended_request) => extended_request.to_der_len(),
            Self::ExtendedResponse(extended_response) => extended_response.to_der_len(),
            Self::IntermediateResponse(intermediate_response) => intermediate_response.to_der_len(),

            Self::UnbindRequest => Ok(2),

            Self::SearchResultDone(ldap_result)
            | Self::AddResponse(ldap_result)
            | Self::DelResponse(ldap_result)
            | Self::ModDnResponse(ldap_result)
            | Self::CompareResponse(ldap_result)
            | Self::ModifyResponse(ModifyResponse {
                result: ldap_result,
            }) => ldap_result.tagged_len(),

            Self::DelRequest(ldap_dn) => ldap_dn.tagged_len(),
            Self::AbandonRequest(message_id) => message_id.tagged_len(),
        }
    }

    fn write_der_header(&self, writer: &mut dyn std::io::Write) -> asn1_rs::SerializeResult<usize> {
        match self {
            Self::BindRequest(bind_request) => bind_request.write_der_header(writer),
            Self::BindResponse(bind_response) => bind_response.write_der_header(writer),
            Self::SearchRequest(search_request) => search_request.write_der_header(writer),
            Self::SearchResultEntry(search_result_entry) => {
                search_result_entry.write_der_header(writer)
            }
            Self::ModifyRequest(modify_request) => modify_request.write_der_header(writer),
            Self::AddRequest(add_request) => add_request.write_der_header(writer),
            Self::UnbindRequest => {
                Header::new(Class::Application, false, Tag(2), Length::Definite(0))
                    .write_der_header(writer)
            }
            Self::ModDnRequest(mod_dn_request) => mod_dn_request.write_der_header(writer),
            Self::CompareRequest(compare_request) => compare_request.write_der_header(writer),
            Self::ExtendedRequest(extended_request) => extended_request.write_der_header(writer),
            Self::ExtendedResponse(extended_response) => extended_response.write_der_header(writer),
            Self::IntermediateResponse(intermediate_response) => {
                intermediate_response.write_der_header(writer)
            }

            Self::SearchResultReference(ldap_strings) => {
                let content_len = ldap_strings.iter().try_fold(0, sum_der_lens)?;
                let header = Header::new(
                    Class::Application,
                    true,
                    <Self as DynTagged>::tag(self),
                    Length::Definite(content_len),
                );
                header.write_der_header(writer)
            }

            Self::SearchResultDone(ldap_result)
            | Self::AddResponse(ldap_result)
            | Self::DelResponse(ldap_result)
            | Self::ModDnResponse(ldap_result)
            | Self::CompareResponse(ldap_result)
            | Self::ModifyResponse(ModifyResponse {
                result: ldap_result,
            }) => ldap_result.write_tagged_header(
                writer,
                Class::Application,
                <Self as DynTagged>::tag(self),
            ),

            Self::AbandonRequest(message_id) => message_id.write_tagged_header(
                writer,
                Class::Application,
                <Self as DynTagged>::tag(self),
            ),

            Self::DelRequest(ldap_dn) => ldap_dn.write_tagged_header(
                writer,
                Class::Application,
                <Self as DynTagged>::tag(self),
            ),
        }
    }

    fn write_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        match self {
            Self::BindRequest(bind_request) => bind_request.write_der_content(writer),
            Self::BindResponse(bind_response) => bind_response.write_der_content(writer),
            Self::UnbindRequest => Ok(0),
            Self::SearchRequest(search_request) => search_request.write_der_content(writer),
            Self::SearchResultDone(ldap_result) => ldap_result.write_der_content(writer),
            Self::SearchResultReference(ldap_strings) => ldap_strings.write_der_content(writer),
            Self::ModifyRequest(modify_request) => modify_request.write_der_content(writer),
            Self::ModifyResponse(modify_response) => {
                modify_response.result.write_der_content(writer)
            }
            Self::AddRequest(add_request) => add_request.write_der_content(writer),
            Self::AddResponse(ldap_result) => ldap_result.write_der_content(writer),
            Self::DelRequest(ldap_dn) => ldap_dn.write_der_content(writer),
            Self::DelResponse(ldap_result) => ldap_result.write_der_content(writer),
            Self::ModDnRequest(mod_dn_request) => mod_dn_request.write_der_content(writer),
            Self::ModDnResponse(ldap_result) => ldap_result.write_der_content(writer),
            Self::CompareRequest(compare_request) => compare_request.write_der_content(writer),
            Self::CompareResponse(ldap_result) => ldap_result.write_der_content(writer),
            Self::AbandonRequest(message_id) => message_id.write_der_content(writer),
            Self::ExtendedRequest(extended_request) => extended_request.write_der_content(writer),
            Self::ExtendedResponse(extended_response) => {
                extended_response.write_der_content(writer)
            }
            Self::IntermediateResponse(intermediate_response) => {
                intermediate_response.write_der_content(writer)
            }

            Self::SearchResultEntry(search_result_entry) => {
                search_result_entry.write_der_content(writer)
            }
        }
    }
}

impl DynTagged for ProtocolOp<'_> {
    fn tag(&self) -> Tag {
        Tag(ProtocolOp::tag(self).0)
    }
}

// BindRequest ::= [APPLICATION 0] SEQUENCE {
//      version                 INTEGER (1 ..  127),
//      name                    LDAPDN,
//      authentication          AuthenticationChoice }
impl StructToDer for BindRequest<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(0);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let ver_len = self.version.to_der_len()?;
        let name_len = self.name.to_der_len()?;
        let auth_len = self.authentication.to_der_len()?;
        Ok(ver_len + name_len + auth_len)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.version.write_der(writer)?;
        written += self.name.write_der(writer)?;
        written += self.authentication.write_der(writer)?;
        Ok(written)
    }
}
struct_to_der!(BindRequest<'_>);

// BindResponse ::= [APPLICATION 1] SEQUENCE {
//      COMPONENTS OF LDAPResult,
//      serverSaslCreds    [7] OCTET STRING OPTIONAL }
impl StructToDer for BindResponse<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(1);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.result.struct_content_len()?;
        if let Some(creds) = &self.server_sasl_creds {
            let creds = OctetString::new(creds);
            result += creds.tagged_len()?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.result.write_der_content(writer)?;
        if let Some(creds) = &self.server_sasl_creds {
            let creds = OctetString::new(creds);
            written += creds.write_tagged(writer, Class::ContextSpecific, Tag(7))?;
        }
        Ok(written)
    }
}
struct_to_der!(BindResponse<'_>);

// UnbindRequest ::= [APPLICATION 2] NULL

//  SubstringFilter ::= SEQUENCE {
//      type           AttributeDescription,
//      substrings     SEQUENCE SIZE (1..MAX) OF substring CHOICE {
//           initial [0] AssertionValue,  -- can occur at most once
//           any     [1] AssertionValue,
//           final   [2] AssertionValue } -- can occur at most once
//  }
//  AssertionValue ::= OCTET STRING
u8_newtype_to_der_octet!(AssertionValue);
impl Substring<'_> {
    #[inline]
    fn get_assertion_val(&self) -> &AssertionValue<'_> {
        match self {
            Self::Initial(av) | Self::Any(av) | Self::Final(av) => av,
        }
    }
    #[inline]
    fn der_content_len(&self) -> asn1_rs::Result<usize> {
        self.get_assertion_val().der_content_len()
    }
}
impl ToDer for Substring<'_> {
    fn to_der_len(&self) -> asn1_rs::Result<usize> {
        size_with_header(self.der_content_len()?)
    }

    fn write_der_header(&self, writer: &mut dyn std::io::Write) -> asn1_rs::SerializeResult<usize> {
        let header = Header::new(
            Class::ContextSpecific,
            false,
            self.tag(),
            Length::Definite(self.der_content_len()?),
        );
        header.write_der_header(writer)
    }

    fn write_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        self.get_assertion_val().write_der_content(writer)
    }
}
impl DynTagged for Substring<'_> {
    fn tag(&self) -> Tag {
        match self {
            Self::Initial(_) => Tag(0),
            Self::Any(_) => Tag(1),
            Self::Final(_) => Tag(2),
        }
    }
}

impl StructToDer for SubstringFilter<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.filter_type.to_der_len()?;
        let substrings_content_len = self.substrings.iter().try_fold(0, sum_der_lens)?;
        result += size_with_header(substrings_content_len)?;
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.filter_type.write_der(writer)?;

        let substrings_content_len = self.substrings.iter().try_fold(0, sum_der_lens)?;
        let substrings_header = Header::new(
            Class::Universal,
            true,
            Tag::Sequence,
            Length::Definite(substrings_content_len),
        );
        written += substrings_header.write_der_header(writer)?;
        for sub in &self.substrings {
            written += sub.write_der(writer)?;
        }
        Ok(written)
    }
}
struct_to_der!(SubstringFilter<'_>);

// MatchingRuleAssertion ::= SEQUENCE {
//    matchingRule    [1] MatchingRuleId OPTIONAL,
//    type            [2] AttributeDescription OPTIONAL,
//    matchValue      [3] AssertionValue,
//    dnAttributes    [4] BOOLEAN DEFAULT FALSE }

str_newtype_to_der!(AttributeDescription);
impl StructToDer for MatchingRuleAssertion<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = 0;
        if let Some(rule) = &self.matching_rule {
            result += rule.tagged_len()?;
        }
        if let Some(ty) = &self.rule_type {
            result += ty.tagged_len()?;
        }
        result += self.assertion_value.tagged_len()?;
        if self.dn_attributes == Some(true) {
            result += true.tagged_len()?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        if let Some(rule) = &self.matching_rule {
            written += rule.write_tagged(writer, Class::ContextSpecific, Tag(1))?;
        }
        if let Some(ty) = &self.rule_type {
            written += ty.write_tagged(writer, Class::ContextSpecific, Tag(2))?;
        }
        written += self
            .assertion_value
            .write_tagged(writer, Class::ContextSpecific, Tag(3))?;
        if self.dn_attributes == Some(true) {
            written += true.write_tagged(writer, Class::ContextSpecific, Tag(4))?;
        }
        Ok(written)
    }
}
struct_to_der!(MatchingRuleAssertion<'_>);

//  Filter ::= CHOICE {
//              and             [0] SET SIZE (1..MAX) OF filter Filter,
//              or              [1] SET SIZE (1..MAX) OF filter Filter,
//              not             [2] Filter,
//              equalityMatch   [3] AttributeValueAssertion,
//              substrings      [4] SubstringFilter,
//              greaterOrEqual  [5] AttributeValueAssertion,
//              lessOrEqual     [6] AttributeValueAssertion,
//              present         [7] AttributeDescription,
//              approxMatch     [8] AttributeValueAssertion,
//              extensibleMatch [9] MatchingRuleAssertion,
//              ...  }
u32_newtype_to_der_enumerated!(SearchScope);
u32_newtype_to_der_enumerated!(DerefAliases);

const FILTER_DEPTH_LIMIT: usize = 32;

thread_local! {
    // `const { .. }` initializers need Rust 1.79; this crate's MSRV is 1.63.
    #[allow(clippy::missing_const_for_thread_local)]
    static FILTER_ENCODE_DEPTH: Cell<usize> = Cell::new(0);
}

struct FilterDepthGuard;

impl FilterDepthGuard {
    fn enter() -> asn1_rs::Result<Self> {
        FILTER_ENCODE_DEPTH.with(|depth| {
            if depth.get() >= FILTER_DEPTH_LIMIT {
                return Err(asn1_rs::Error::BerMaxDepth);
            }
            depth.set(depth.get() + 1);
            Ok(Self)
        })
    }
}

impl Drop for FilterDepthGuard {
    fn drop(&mut self) {
        FILTER_ENCODE_DEPTH.with(|depth| depth.set(depth.get() - 1));
    }
}

impl ToDerContentLen for Filter<'_> {
    const CONTENT_IS_CONSTRUCTED: bool = true;

    fn der_content_len(&self) -> asn1_rs::Result<usize> {
        let _guard = FilterDepthGuard::enter()?;
        Ok(match self {
            Self::And(filters) | Self::Or(filters) => filters.iter().try_fold(0, sum_der_lens)?,
            Self::Not(filter) => filter.to_der_len()?,
            Self::Substrings(substring_filter) => substring_filter.struct_content_len()?,
            Self::EqualityMatch(ava)
            | Self::GreaterOrEqual(ava)
            | Self::LessOrEqual(ava)
            | Self::ApproxMatch(ava) => ava.struct_content_len()?,
            Self::Present(ldap_string) => ldap_string.der_content_len()?,
            Self::ExtensibleMatch(mra) => mra.struct_content_len()?,
        })
    }
}
impl ToDer for Filter<'_> {
    fn to_der_len(&self) -> asn1_rs::Result<usize> {
        size_with_header(self.der_content_len()?)
    }

    fn write_der_header(&self, writer: &mut dyn std::io::Write) -> asn1_rs::SerializeResult<usize> {
        let header = Header::new(
            Class::ContextSpecific,
            true,
            self.tag(),
            Length::Definite(self.der_content_len()?),
        );
        header.write_der_header(writer)
    }

    fn write_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let _guard = FilterDepthGuard::enter()?;
        match self {
            Self::And(filters) | Self::Or(filters) => {
                let mut written = 0;
                for filter in filters {
                    written += filter.write_der(writer)?;
                }
                Ok(written)
            }
            Self::Not(filter) => filter.write_der(writer),
            Self::Substrings(substring_filter) => substring_filter.write_der_content(writer),
            Self::EqualityMatch(ava)
            | Self::GreaterOrEqual(ava)
            | Self::LessOrEqual(ava)
            | Self::ApproxMatch(ava) => ava.write_der_content(writer),
            Self::Present(ldap_string) => ldap_string.write_der_content(writer),
            Self::ExtensibleMatch(mra) => mra.write_der_content(writer),
        }
    }
}
impl DynTagged for Filter<'_> {
    fn tag(&self) -> Tag {
        Tag(match self {
            Self::And(_) => 0,
            Self::Or(_) => 1,
            Self::Not(_) => 2,
            Self::EqualityMatch(_) => 3,
            Self::Substrings(_) => 4,
            Self::GreaterOrEqual(_) => 5,
            Self::LessOrEqual(_) => 6,
            Self::Present(_) => 7,
            Self::ApproxMatch(_) => 8,
            Self::ExtensibleMatch(_) => 9,
        })
    }
}

// SearchRequest ::= [APPLICATION 3] SEQUENCE {
//      baseObject      LDAPDN,
//      scope           ENUMERATED {
//           baseObject              (0),
//           singleLevel             (1),
//           wholeSubtree            (2),
//           ...  },
//      derefAliases    ENUMERATED {
//           neverDerefAliases       (0),
//           derefInSearching        (1),
//           derefFindingBaseObj     (2),
//           derefAlways             (3) },
//      sizeLimit       INTEGER (0 ..  maxInt),
//      timeLimit       INTEGER (0 ..  maxInt),
//      typesOnly       BOOLEAN,
//      filter          Filter,
//      attributes      AttributeSelection }

impl StructToDer for SearchRequest<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(3);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.base_object.to_der_len()?;
        result += self.scope.to_der_len()?;
        result += self.deref_aliases.to_der_len()?;
        result += self.size_limit.to_der_len()?;
        result += self.time_limit.to_der_len()?;
        result += self.types_only.to_der_len()?;
        result += self.filter.to_der_len()?;
        let attr_content_len = self.attributes.iter().try_fold(0, sum_der_lens)?;
        result += size_with_header(attr_content_len)?;
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.base_object.write_der(writer)?;
        written += self.scope.write_der(writer)?;
        written += self.deref_aliases.write_der(writer)?;
        written += self.size_limit.write_der(writer)?;
        written += self.time_limit.write_der(writer)?;
        written += self.types_only.write_der(writer)?;
        written += self.filter.write_der(writer)?;

        let attr_content_len = self.attributes.iter().try_fold(0, sum_der_lens)?;
        let attr_seq_head = Header::new(
            Class::Universal,
            true,
            Tag::Sequence,
            Length::Definite(attr_content_len),
        );
        written += attr_seq_head.write_der_header(writer)?;
        for attr in &self.attributes {
            written += attr.write_der(writer)?;
        }
        Ok(written)
    }
}
struct_to_der!(SearchRequest<'_>);

// SearchResultEntry ::= [APPLICATION 4] SEQUENCE {
//     objectName      LDAPDN,
//     attributes      PartialAttributeList }
impl StructToDer for SearchResultEntry<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(4);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let name_len = self.object_name.to_der_len()?;
        let attr_content_len = self.attributes.iter().try_fold(0, sum_der_lens)?;
        let attr_len = size_with_header(attr_content_len)?;
        Ok(name_len + attr_len)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.object_name.write_der(writer)?;

        let attr_content_len = self.attributes.iter().try_fold(0, sum_der_lens)?;
        let attr_seq_head = Header::new(
            Class::Universal,
            true,
            Tag::Sequence,
            Length::Definite(attr_content_len),
        );
        written += attr_seq_head.write_der_header(writer)?;
        for attr in &self.attributes {
            written += attr.write_der(writer)?;
        }

        Ok(written)
    }
}
struct_to_der!(SearchResultEntry<'_>);

// SearchResultDone ::= [APPLICATION 5] LDAPResult

// ModifyRequest ::= [APPLICATION 6] SEQUENCE {
//     object          LDAPDN,
//     changes         SEQUENCE OF change SEQUENCE {
//          operation       ENUMERATED {
//               add     (0),
//               delete  (1),
//               replace (2),
//               ...  },
//          modification    PartialAttribute } }
impl StructToDer for ModifyRequest<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(6);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let object_len = self.object.to_der_len()?;

        let changes_content_len = self.changes.iter().try_fold(0, sum_der_lens)?;
        let changes_len = size_with_header(changes_content_len)?;
        Ok(object_len + changes_len)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.object.write_der(writer)?;

        let changes_content_len = self.changes.iter().try_fold(0, sum_der_lens)?;
        let changes_header = Header::new(
            Class::Universal,
            true,
            Tag::Sequence,
            Length::Definite(changes_content_len),
        );
        written += changes_header.write_der_header(writer)?;
        for change in &self.changes {
            written += change.write_der(writer)?;
        }
        Ok(written)
    }
}
struct_to_der!(ModifyRequest<'_>);

// ModifyResponse ::= [APPLICATION 7] LDAPResult

// AddRequest ::= [APPLICATION 8] SEQUENCE {
//     entry           LDAPDN,
//     attributes      AttributeList }
impl StructToDer for AddRequest<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(8);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let entry_len = self.entry.to_der_len()?;
        let attrs_content_len = self.attributes.iter().try_fold(0, sum_der_lens)?;
        let attrs_len = size_with_header(attrs_content_len)?;
        Ok(entry_len + attrs_len)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.entry.write_der(writer)?;

        let attrs_content_len = self.attributes.iter().try_fold(0, sum_der_lens)?;
        let attrs_header = Header::new(
            Class::Universal,
            true,
            Tag::Sequence,
            Length::Definite(attrs_content_len),
        );
        written += attrs_header.write_der_header(writer)?;
        for attr in &self.attributes {
            written += attr.write_der(writer)?;
        }
        Ok(written)
    }
}
struct_to_der!(AddRequest<'_>);

// AddResponse ::= [APPLICATION 9] LDAPResult

// DelRequest ::= [APPLICATION 10] LDAPDN

// DelResponse ::= [APPLICATION 11] LDAPResult

// ModifyDNRequest ::= [APPLICATION 12] SEQUENCE {
//     entry           LDAPDN,
//     newrdn          RelativeLDAPDN,
//     deleteoldrdn    BOOLEAN,
//     newSuperior     [0] LDAPDN OPTIONAL }
impl StructToDer for ModDnRequest<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(12);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.entry.to_der_len()?;
        result += self.newrdn.to_der_len()?;
        result += self.deleteoldrdn.to_der_len()?;
        if let Some(newsup) = &self.newsuperior {
            result += newsup.tagged_len()?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.entry.write_der(writer)?;
        written += self.newrdn.write_der(writer)?;
        written += self.deleteoldrdn.write_der(writer)?;
        if let Some(newsup) = &self.newsuperior {
            written += newsup.write_tagged(writer, Class::ContextSpecific, Tag(0))?;
        }
        Ok(written)
    }
}
struct_to_der!(ModDnRequest<'_>);

// ModifyDNResponse ::= [APPLICATION 13] LDAPResult

// CompareRequest ::= [APPLICATION 14] SEQUENCE {
//     entry           LDAPDN,
//     ava             AttributeValueAssertion }

// AttributeValueAssertion ::= SEQUENCE {
//      attributeDesc   AttributeDescription,
//      assertionValue  AssertionValue }

// AssertionValue ::= OCTET STRING
impl StructToDer for AttributeValueAssertion<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.attribute_desc.to_der_len()?;
        result += OctetString::new(&self.assertion_value).to_der_len()?;
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.attribute_desc.write_der(writer)?;
        written += OctetString::new(&self.assertion_value).write_der(writer)?;
        Ok(written)
    }
}
struct_to_der!(AttributeValueAssertion<'_>);

impl StructToDer for CompareRequest<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(14);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.entry.to_der_len()?;
        result += self.ava.to_der_len()?;
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.entry.write_der(writer)?;
        written += self.ava.write_der(writer)?;
        Ok(written)
    }
}
struct_to_der!(CompareRequest<'_>);

// CompareResponse ::= [APPLICATION 15] LDAPResult

// AbandonRequest ::= [APPLICATION 16] MessageID

// SearchResultReference ::= [APPLICATION 19] SEQUENCE
//                                   SIZE (1..MAX) OF uri URI

// ExtendedRequest ::= [APPLICATION 23] SEQUENCE {
//     requestName      [0] LDAPOID,
//     requestValue     [1] OCTET STRING OPTIONAL }
impl StructToDer for ExtendedRequest<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(23);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.request_name.tagged_len()?;
        if let Some(val) = &self.request_value {
            result += OctetString::new(val).tagged_len()?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;

        written += self
            .request_name
            .write_tagged(writer, Class::ContextSpecific, Tag(0))?;

        if let Some(val) = &self.request_value {
            written +=
                OctetString::new(val).write_tagged(writer, Class::ContextSpecific, Tag(1))?;
        }
        Ok(written)
    }
}
struct_to_der!(ExtendedRequest<'_>);

// ExtendedResponse ::= [APPLICATION 24] SEQUENCE {
//     COMPONENTS OF LDAPResult,
//     responseName     [10] LDAPOID OPTIONAL,
//     responseValue    [11] OCTET STRING OPTIONAL }
impl StructToDer for ExtendedResponse<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(24);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.result.struct_content_len()?;
        if let Some(name) = &self.response_name {
            result += name.tagged_len()?;
        }
        if let Some(val) = &self.response_value {
            result += OctetString::new(val).tagged_len()?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;

        written += self.result.write_der_content(writer)?;

        if let Some(name) = &self.response_name {
            written += name.write_tagged(writer, Class::ContextSpecific, Tag(10))?;
        }

        if let Some(val) = &self.response_value {
            let val = OctetString::new(val);
            written += val.write_tagged(writer, Class::ContextSpecific, Tag(11))?;
        }
        Ok(written)
    }
}
struct_to_der!(ExtendedResponse<'_>);

// IntermediateResponse ::= [APPLICATION 25] SEQUENCE {
//      responseName     [0] LDAPOID OPTIONAL,
//      responseValue    [1] OCTET STRING OPTIONAL }
impl StructToDer for IntermediateResponse<'_> {
    const CLASS: Class = Class::Application;
    const TAG: Tag = Tag(25);

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = 0;
        if let Some(name) = &self.response_name {
            result += name.tagged_len()?;
        }
        if let Some(val) = &self.response_value {
            result += OctetString::new(val).tagged_len()?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;

        if let Some(name) = &self.response_name {
            written += name.write_tagged(writer, Class::ContextSpecific, Tag(0))?;
        }

        if let Some(val) = &self.response_value {
            let val = OctetString::new(val);
            written += val.write_tagged(writer, Class::ContextSpecific, Tag(1))?;
        }
        Ok(written)
    }
}
struct_to_der!(IntermediateResponse<'_>);

// AuthenticationChoice ::= CHOICE {
//      simple                  [0] OCTET STRING,
//                              -- 1 and 2 reserved
//      sasl                    [3] SaslCredentials,
//      ...  }
impl ToDer for AuthenticationChoice<'_> {
    fn to_der_len(&self) -> asn1_rs::Result<usize> {
        match self {
            Self::Simple(cow) => OctetString::new(cow).tagged_len(),
            Self::Sasl(cred) => cred.tagged_len(),
        }
    }

    fn write_der_header(&self, writer: &mut dyn std::io::Write) -> asn1_rs::SerializeResult<usize> {
        match self {
            Self::Simple(cow) => {
                OctetString::new(cow).write_tagged_header(writer, Class::ContextSpecific, Tag(0))
            }
            Self::Sasl(cred) => cred.write_tagged_header(writer, Class::ContextSpecific, Tag(3)),
        }
    }

    fn write_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        Ok(match self {
            Self::Simple(cow) => {
                writer.write_all(cow)?;
                cow.len()
            }
            Self::Sasl(sasl) => sasl.write_der_content(writer)?,
        })
    }
}

impl DynTagged for AuthenticationChoice<'_> {
    fn tag(&self) -> Tag {
        match self {
            Self::Simple(_) => Tag(0),
            Self::Sasl(_) => Tag(3),
        }
    }
}

// SaslCredentials ::= SEQUENCE {
//      mechanism               LDAPString,
//      credentials             OCTET STRING OPTIONAL }
impl StructToDer for SaslCredentials<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.mechanism.to_der_len()?;
        if let Some(cred) = &self.credentials {
            result += size_with_header(cred.len())?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.mechanism.write_der(writer)?;
        if let Some(cred) = &self.credentials {
            written += OctetString::new(cred).write_der(writer)?;
        }
        Ok(written)
    }
}
struct_to_der!(SaslCredentials<'_>);

// AttributeSelection ::= SEQUENCE OF selector LDAPString
//      -- The LDAPString is constrained to
//      -- <attributeSelector> in Section 4.5.1.8

// PartialAttributeList ::= SEQUENCE OF partialAttribute PartialAttribute

// AttributeList ::= SEQUENCE OF attribute Attribute

// PartialAttribute ::= SEQUENCE {
//      type       AttributeDescription,
//      vals       SET OF value AttributeValue }
attribute_like_to_der!(PartialAttribute);

// Attribute ::= PartialAttribute(WITH COMPONENTS {
//      ...,
//      vals (SIZE(1..MAX))})
attribute_like_to_der!(Attribute);

// change SEQUENCE {
//          operation       ENUMERATED {
//               add     (0),
//               delete  (1),
//               replace (2),
//               ...  },
//          modification    PartialAttribute }
u32_newtype_to_der_enumerated!(Operation);
impl StructToDer for Change<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.operation.to_der_len()?;
        result += self.modification.to_der_len()?;
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.operation.write_der(writer)?;
        written += self.modification.write_der(writer)?;
        Ok(written)
    }
}
struct_to_der!(Change<'_>);

// Control ::= SEQUENCE {
//     controlType             LDAPOID,
//     criticality             BOOLEAN DEFAULT FALSE,
//     controlValue            OCTET STRING OPTIONAL }
impl StructToDer for Control<'_> {
    const CLASS: Class = Class::Universal;
    const TAG: Tag = Tag::Sequence;

    fn struct_content_len(&self) -> asn1_rs::Result<usize> {
        let mut result = self.control_type.to_der_len()?;
        if self.criticality {
            result += self.criticality.to_der_len()?;
        }
        if let Some(val) = &self.control_value {
            result += OctetString::new(val).to_der_len()?;
        }
        Ok(result)
    }

    fn write_struct_der_content(
        &self,
        writer: &mut dyn std::io::Write,
    ) -> asn1_rs::SerializeResult<usize> {
        let mut written = 0;
        written += self.control_type.write_der(writer)?;
        if self.criticality {
            written += self.criticality.write_der(writer)?;
        }
        if let Some(val) = &self.control_value {
            written += OctetString::new(val).write_der(writer)?;
        }
        Ok(written)
    }
}

struct_to_der!(Control<'_>);

// ===== Tests =====

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;
    use asn1_rs::FromBer;

    #[test]
    fn test_encode_bind_request() {
        let data = BindRequest {
            version: 3,
            name: LdapDN(Cow::Borrowed("xxxxxxxxxxx@xx.xxx.xxxxx.net")),
            authentication: AuthenticationChoice::Simple(Cow::Borrowed(b"passwor8d1")),
        };

        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = BindRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_bind_request_sasl() {
        let data = BindRequest {
            version: 3,
            name: LdapDN(Cow::Borrowed("")),
            authentication: AuthenticationChoice::Sasl(SaslCredentials {
                mechanism: LdapString(Cow::Borrowed("GSS_SPNEGO")),
                credentials: None,
            }),
        };

        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = BindRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_bind_response_minimal() {
        let data = BindResponse {
            result: LdapResult {
                result_code: ResultCode::Success,
                matched_dn: LdapDN(Cow::Borrowed("")),
                diagnostic_message: LdapString(Cow::Borrowed("")),
            },
            server_sasl_creds: None,
        };

        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = BindResponse::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_bind_response_sasl() {
        let data = BindResponse {
            result: LdapResult {
                result_code: ResultCode::Success,
                matched_dn: LdapDN(Cow::Borrowed("")),
                diagnostic_message: LdapString(Cow::Borrowed("")),
            },
            server_sasl_creds: Some(Cow::Borrowed(b"creds")),
        };

        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = BindResponse::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_unbind_request() {
        let data = ProtocolOp::UnbindRequest;

        let encoded = data.to_der_vec().expect("encoding failed");

        assert_eq!(&encoded, &[0x42, 0x00]);
    }

    #[test]
    fn test_encode_search_request() {
        let data = SearchRequest {
            base_object: LdapDN(Cow::Borrowed("DC=xx,DC=xxx,DC=xxxxx,DC=net")),
            scope: SearchScope::WholeSubtree,
            deref_aliases: DerefAliases::DerefAlways,
            size_limit: 0x0,
            time_limit: 0x0,
            types_only: false,
            filter: Filter::And(vec![
                Filter::Present(LdapString(Cow::Borrowed("objectclass"))),
                Filter::EqualityMatch(AttributeValueAssertion {
                    attribute_desc: LdapString(Cow::Borrowed("sAMAccountName")),
                    assertion_value: Cow::Borrowed(b"xxxxxxxx"),
                }),
            ]),
            attributes: vec![LdapString(Cow::Borrowed("sAMAccountName"))],
        };

        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = SearchRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_search_result_entry() {
        let data = SearchResultEntry {
            object_name: LdapDN(Cow::Borrowed(
                "CN=xxxxxxxx,OU=Users,OU=Accounts,DC=xx,DC=xxx,DC=xxxxx,DC=net",
            )),
            attributes: vec![PartialAttribute {
                attr_type: LdapString(Cow::Borrowed("sAMAccountName")),
                attr_vals: vec![AttributeValue(Cow::Borrowed(b"xxxxxxxx"))],
            }],
        };

        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = SearchResultEntry::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_search_result_done() {
        let data = LdapMessage {
            message_id: MessageID(0),
            protocol_op: ProtocolOp::SearchResultDone(LdapResult {
                result_code: ResultCode::Success,
                matched_dn: LdapDN(Cow::Borrowed("")),
                diagnostic_message: LdapString(Cow::Borrowed("")),
            }),
            controls: None,
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = LdapMessage::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_search_result_ref() {
        let data = LdapMessage {
            message_id: MessageID(0),
            protocol_op: ProtocolOp::SearchResultReference(vec![LdapString(Cow::Borrowed(
                "ldap://DomainDnsZones.rccad.net/DC=DomainDnsZones,DC=rccad,DC=net",
            ))]),
            controls: None,
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = LdapMessage::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_extended_req() {
        let data = ExtendedRequest {
            request_name: LdapOID(Cow::Borrowed("1.3.6.1.4.1.1466.20037")),
            request_value: None,
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = ExtendedRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_extended_response() {
        let data = ExtendedResponse {
            result: LdapResult {
                result_code: ResultCode::Success,
                matched_dn: LdapDN(Cow::Borrowed("")),
                diagnostic_message: LdapString(Cow::Borrowed("")),
            },
            response_name: None,
            response_value: None,
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = ExtendedResponse::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_modify_request() {
        let data = ModifyRequest {
            object: LdapDN(Cow::Borrowed("cn=username1,ou=users,dc=xxx,dc=internet")),
            changes: vec![Change {
                operation: Operation::Replace,
                modification: PartialAttribute {
                    attr_type: LdapString(Cow::Borrowed("description")),
                    attr_vals: vec![AttributeValue(Cow::Borrowed(b"test user 1"))],
                },
            }],
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = ModifyRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_modify_response() {
        let data = LdapMessage {
            message_id: MessageID(0),
            protocol_op: ProtocolOp::ModifyResponse(ModifyResponse {
                result: LdapResult {
                    result_code: ResultCode::Success,
                    matched_dn: LdapDN(Cow::Borrowed("")),
                    diagnostic_message: LdapString(Cow::Borrowed("")),
                },
            }),
            controls: None,
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = LdapMessage::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_add_request() {
        let data = AddRequest {
            entry: LdapDN(Cow::Borrowed("cn=test,dc=example,dc=com")),
            attributes: vec![Attribute {
                attr_type: LdapString(Cow::Borrowed("objectClass")),
                attr_vals: vec![
                    AttributeValue(Cow::Borrowed(b"top")),
                    AttributeValue(Cow::Borrowed(b"person")),
                ],
            }],
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = AddRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_del_request() {
        let msg = LdapMessage {
            message_id: MessageID(1),
            protocol_op: ProtocolOp::DelRequest(LdapDN(Cow::Borrowed("cn=test,dc=example,dc=com"))),
            controls: None,
        };
        let encoded = msg.to_der_vec().expect("encoding failed");
        let (rem, decoded) = LdapMessage::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_encode_del_response() {
        let msg = LdapMessage {
            message_id: MessageID(1),
            protocol_op: ProtocolOp::DelResponse(LdapResult {
                result_code: ResultCode::Success,
                matched_dn: LdapDN(Cow::Borrowed("")),
                diagnostic_message: LdapString(Cow::Borrowed("")),
            }),
            controls: None,
        };
        let encoded = msg.to_der_vec().expect("encoding failed");
        let (rem, decoded) = LdapMessage::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_encode_moddn_request_no_superior() {
        let data = ModDnRequest {
            entry: LdapDN(Cow::Borrowed("cn=test,dc=example,dc=com")),
            newrdn: RelativeLdapDN(Cow::Borrowed("cn=test2")),
            deleteoldrdn: true,
            newsuperior: None,
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = ModDnRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_moddn_request_with_superior() {
        let data = ModDnRequest {
            entry: LdapDN(Cow::Borrowed("cn=test,dc=example,dc=com")),
            newrdn: RelativeLdapDN(Cow::Borrowed("cn=test2")),
            deleteoldrdn: false,
            newsuperior: Some(LdapDN(Cow::Borrowed("dc=example,dc=com"))),
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = ModDnRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_compare_request() {
        let data = CompareRequest {
            entry: LdapDN(Cow::Borrowed("cn=test,dc=example,dc=com")),
            ava: AttributeValueAssertion {
                attribute_desc: LdapString(Cow::Borrowed("cn")),
                assertion_value: Cow::Borrowed(b"test"),
            },
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = CompareRequest::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_abandon_request() {
        let msg = LdapMessage {
            message_id: MessageID(6),
            protocol_op: ProtocolOp::AbandonRequest(MessageID(5)),
            controls: None,
        };
        let encoded = msg.to_der_vec().expect("encoding failed");
        let (rem, decoded) = LdapMessage::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_encode_control() {
        let data = Control {
            control_type: LdapOID(Cow::Borrowed("1.2.840.113556.1.4.319")),
            criticality: true,
            control_value: Some(Cow::Borrowed(&b"pagedresults"[..])),
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = Control::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_message_with_controls() {
        let msg = LdapMessage {
            message_id: MessageID(1),
            protocol_op: ProtocolOp::DelRequest(LdapDN(Cow::Borrowed("cn=test,dc=example,dc=com"))),
            controls: Some(vec![Control {
                control_type: LdapOID(Cow::Borrowed("1.2.840.113556.1.4.319")),
                criticality: true,
                control_value: Some(Cow::Borrowed(&b"pagedresults"[..])),
            }]),
        };
        let encoded = msg.to_der_vec().expect("encoding failed");
        let (rem, decoded) = LdapMessage::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_encode_substring_filter() {
        let data = Filter::Substrings(SubstringFilter {
            filter_type: LdapString(Cow::Borrowed("cn")),
            substrings: vec![
                Substring::Initial(AssertionValue(Cow::Borrowed(b"al"))),
                Substring::Any(AssertionValue(Cow::Borrowed(b"ic"))),
                Substring::Final(AssertionValue(Cow::Borrowed(b"e"))),
            ],
        });
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = Filter::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encode_filter_variants() {
        let filters = vec![
            Filter::Not(Box::new(Filter::Present(LdapString(Cow::Borrowed("cn"))))),
            Filter::Or(vec![
                Filter::Present(LdapString(Cow::Borrowed("cn"))),
                Filter::Present(LdapString(Cow::Borrowed("sn"))),
            ]),
            Filter::GreaterOrEqual(AttributeValueAssertion {
                attribute_desc: LdapString(Cow::Borrowed("age")),
                assertion_value: Cow::Borrowed(b"18"),
            }),
            Filter::LessOrEqual(AttributeValueAssertion {
                attribute_desc: LdapString(Cow::Borrowed("age")),
                assertion_value: Cow::Borrowed(b"65"),
            }),
            Filter::ApproxMatch(AttributeValueAssertion {
                attribute_desc: LdapString(Cow::Borrowed("sn")),
                assertion_value: Cow::Borrowed(b"smith"),
            }),
        ];
        for f in filters {
            let encoded = f.to_der_vec().expect("encoding failed");
            let (rem, decoded) = Filter::from_ber(&encoded).expect("parsing failed");
            assert!(rem.is_empty());
            assert_eq!(decoded, f);
        }
    }

    #[test]
    fn test_encode_extensible_match_full() {
        let f = Filter::ExtensibleMatch(MatchingRuleAssertion {
            matching_rule: Some(LdapString(Cow::Borrowed("2.5.13.2"))),
            rule_type: Some(AttributeDescription(Cow::Borrowed("cn"))),
            assertion_value: AssertionValue(Cow::Borrowed(b"test")),
            dn_attributes: Some(true),
        });
        let encoded = f.to_der_vec().expect("encoding failed");
        let (rem, decoded) = Filter::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, f);
    }

    #[test]
    fn test_encode_intermediate_response_with_name_and_value() {
        let data = IntermediateResponse {
            response_name: Some(LdapOID(Cow::Borrowed("1.2.3"))),
            response_value: Some(Cow::Borrowed(&b"hello"[..])),
        };
        let encoded = data.to_der_vec().expect("encoding failed");
        let (rem, decoded) = IntermediateResponse::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, data);
    }

    fn nested_not_filter(depth: usize) -> Filter<'static> {
        let mut filter = Filter::Present(LdapString(Cow::Borrowed("cn")));
        for _ in 0..depth {
            filter = Filter::Not(Box::new(filter));
        }
        filter
    }

    #[test]
    fn test_encode_filter_within_depth_limit_round_trips() {
        let filter = nested_not_filter(FILTER_DEPTH_LIMIT - 1);
        let encoded = filter.to_der_vec().expect("encoding failed");
        let (rem, decoded) = Filter::from_ber(&encoded).expect("parsing failed");
        assert!(rem.is_empty());
        assert_eq!(decoded, filter);
    }

    #[test]
    fn test_encode_filter_beyond_depth_limit_errors_without_crashing() {
        let filter = nested_not_filter(FILTER_DEPTH_LIMIT * 4);
        let err = filter
            .to_der_vec()
            .expect_err("encoding an over-deep filter must fail");
        assert!(matches!(
            err,
            asn1_rs::SerializeError::ASN1Error(asn1_rs::Error::BerMaxDepth)
        ));
    }
}
