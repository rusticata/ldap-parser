#![no_main]
use ldap_parser::ldap::LdapMessage;
use ldap_parser::{FromBer, ToDer};
use libfuzzer_sys::fuzz_target;

// Anything the parser accepts should re-encode and parse back to an
// identical message.
fuzz_target!(|data: &[u8]| {
    if let Ok((_rem, msg)) = LdapMessage::from_ber(data) {
        let encoded = msg
            .to_der_vec()
            .expect("encoding a successfully parsed message must not fail");
        let (_rem2, msg2) =
            LdapMessage::from_ber(&encoded).expect("re-parsing our own encoding must succeed");
        assert_eq!(msg2, msg, "round-trip through the encoder changed the message");
    }
});
