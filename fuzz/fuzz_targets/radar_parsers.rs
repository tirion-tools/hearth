#![no_main]

use std::net::Ipv4Addr;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Binary protocol parsers (TLS records, X.509 DER, SSH KEXINIT, DNS TXT, SMBv1)
    let _ = hearth_radar::fingerprint::parse_tls_server_records(data);
    let _ = hearth_radar::fingerprint::parse_x509_cert_fossils(data);
    let _ = hearth_radar::fingerprint::parse_ssh_kexinit_is_legacy_only(data);
    let _ = hearth_radar::fingerprint::parse_dns_txt_answer(data, 0x1234);
    let _ = hearth_radar::fingerprint::parse_smbv1_negotiate_response(data);

    // UTF-8 text protocol parsers (SSDP XML/headers, HTTP, RTSP, UPnP, ARP)
    let text = String::from_utf8_lossy(data);
    let _ = hearth_radar::lan::parse_ssdp_response(&text);
    let _ = hearth_radar::lan::validate_ssdp_location(&text, Ipv4Addr::new(192, 168, 1, 10));
    let _ = hearth_radar::lan::parse_ssdp_device_xml(&text, Some(&text));
    let _ = hearth_radar::fingerprint::parse_http_response(&text, 80);
    let _ = hearth_radar::fingerprint::parse_rtsp_response(&text, 554);
    let _ = hearth_radar::fingerprint::parse_upnp_root_desc(&text);
    let _ = hearth_radar::fingerprint::parse_upnp_port_mapping_xml(&text);
    let _ = hearth_radar::lan::parse_arp_a_output(&text);
});
