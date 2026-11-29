#![no_main]
use libfuzzer_sys::fuzz_target;
use syslog_sniffer::parse_syslog_packet;

fuzz_target!(|data: &[u8]| {
    if let Some(parsed) = parse_syslog_packet(data) {
        if let Some(ref hostname) = parsed.hostname {
            // Lossy UTF-8 decoding can expand each invalid byte to U+FFFD (3 bytes).
            let max_len = if parsed.is_non_utf8 {
                data.len().saturating_mul(3)
            } else {
                data.len()
            };
            assert!(hostname.len() <= max_len);
            assert!(hostname.chars().count() <= data.len());
            assert!(parsed.message.contains(hostname.as_ref()));
        }
    }
});
