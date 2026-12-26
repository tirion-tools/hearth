//! Adversarial red-team tests for `hearth-radar` network & parser hardening:
//! - Non-RFC-1918 / cloud metadata / public IP refusal
//! - Spoofed DNS transaction ID & truncated/cyclic DNS compression pointer DoS
//! - Malicious oversized HTTP/XML responses & XSS/control-char injection in banners

use std::net::Ipv4Addr;
use std::time::Duration;

use hearth_radar::fingerprint::{
    fingerprint_lan_device, is_private_home_ipv4, parse_dns_txt_answer, parse_http_response,
    parse_rtsp_response, parse_ssh_banner, parse_upnp_root_desc,
};

#[test]
fn redteam_refuses_cloud_metadata_cgnat_and_public_ips_without_probing() {
    let forbidden = [
        Ipv4Addr::new(169, 254, 169, 254), // AWS/GCP/Azure metadata SSRF target
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(100, 64, 0, 1),      // Carrier-grade NAT
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(224, 0, 0, 251),     // Multicast
        Ipv4Addr::new(192, 168, 1, 255),   // Broadcast
    ];
    for ip in forbidden {
        assert!(!is_private_home_ipv4(ip), "must refuse {ip}");
        // Must return immediately with zero services probed
        let fp = fingerprint_lan_device(ip, true, Duration::from_millis(50));
        assert!(fp.services.is_empty(), "probed forbidden IP {ip}!");
    }
}

#[test]
fn redteam_dns_compression_pointer_loop_and_txid_spoof_never_hang_or_accept() {
    // Cyclic DNS pointer at offset 12 pointing to offset 12 (`0xC0 0x0C`) -> must return None instantly
    let mut cyclic = vec![0x4D, 0x4B, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    cyclic.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10, 0x00, 0x03]);
    assert!(parse_dns_txt_answer(&cyclic, 0x4D4B).is_none());

    // Wrong TXID rejected even on otherwise valid response
    let mut wrong_txid = vec![0x99, 0x99, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    wrong_txid.extend_from_slice(&[0x00, 0x00, 0x10, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x04]);
    wrong_txid.extend_from_slice(b"bind");
    assert!(parse_dns_txt_answer(&wrong_txid, 0x4D4B).is_none());
}

#[test]
fn redteam_oversized_rogue_lan_banners_are_strictly_bounded() {
    let huge_ssh = format!("SSH-2.0-dropbear_2025.88-{}", "A".repeat(100_000));
    let ssh = parse_ssh_banner(&huge_ssh, 22).unwrap();
    assert!(ssh.raw_banner.len() <= 160);
    assert_eq!(ssh.version.as_deref(), Some("2025.88"));

    let huge_http = format!(
        "HTTP/1.1 200 OK\r\nServer: Boa/0.94 {}\r\n\r\n<title>{}</title>",
        "X".repeat(50_000),
        "Y".repeat(50_000)
    );
    let http = parse_http_response(&huge_http, 80).unwrap();
    assert!(http.service.unwrap().raw_banner.len() <= 140);

    let huge_xml = format!("<root><device><modelName>{}</modelName></device></root>", "Z".repeat(50_000));
    let desc = parse_upnp_root_desc(&huge_xml);
    assert!(desc.model_name.unwrap().len() <= 120);

    let huge_rtsp = format!("RTSP/1.0 200 OK\r\nServer: {}\r\n\r\n", "R".repeat(50_000));
    let rtsp = parse_rtsp_response(&huge_rtsp, 554).unwrap();
    assert!(rtsp.raw_banner.len() <= 120);
}

#[test]
fn redteam_double_nat_isp_router_discovery_enforces_cgnat_public_and_corporate_boundaries() {
    use hearth_radar::lan::{UpstreamGatewayKind, parse_private_upstream_hops};

    let local_gw = Ipv4Addr::new(192, 168, 1, 1);

    // 1. Linux `tracepath -n -m 4 1.1.1.1`: PC -> Wi-Fi router -> ISP router -> public internet
    let linux_tracepath = "\
 1?: [LOCALHOST]                      pmtu 1500
 1:  192.168.1.1                                           1.123ms
 1:  192.168.1.1                                           0.980ms
 2:  192.168.2.1                                           2.410ms
 3:  198.51.100.1                                          9.110ms
 4:  203.0.113.5                                          14.200ms
";
    let up = parse_private_upstream_hops(linux_tracepath, local_gw);
    assert_eq!(up.len(), 1, "expected exactly 1 upstream ISP router: {up:?}");
    assert_eq!(up[0].ip, Ipv4Addr::new(192, 168, 2, 1));
    assert_eq!(up[0].hop, 2);
    assert_eq!(up[0].kind, UpstreamGatewayKind::CascadedIspRouter);

    // 2. Windows `tracert -d -h 4 -w 600 1.1.1.1`: PC -> Mesh -> Wi-Fi -> ISP router -> public
    let win_tracert = "\
Tracing route to 1.1.1.1 over a maximum of 4 hops

  1     1 ms     1 ms     1 ms  192.168.50.1
  2     2 ms     2 ms     2 ms  10.0.0.1
  3    11 ms    10 ms    10 ms  198.51.100.44
  4    15 ms    14 ms    15 ms  1.1.1.1
";
    let win_up = parse_private_upstream_hops(win_tracert, Ipv4Addr::new(192, 168, 50, 1));
    assert_eq!(win_up.len(), 1);
    assert_eq!(win_up[0].ip, Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(win_up[0].hop, 2);

    // 3. CGNAT boundary stop (`100.64.0.1`): MUST stop immediately and NEVER include a private IP after CGNAT!
    let cgnat_trace = "\
 1:  192.168.1.1     1.0ms
 2:  100.64.0.1      5.0ms
 3:  10.20.30.1      9.0ms
";
    assert!(
        parse_private_upstream_hops(cgnat_trace, local_gw).is_empty(),
        "must stop at CGNAT 100.64.0.1 and never touch hops past ISP edge"
    );

    // 4. Public-IP boundary stop: MUST never include an RFC 1918 hop appearing AFTER a public hop!
    let post_public = "\
 1:  192.168.1.1     1.0ms
 2:  203.0.113.1     6.0ms
 3:  10.99.0.1       9.0ms
";
    assert!(parse_private_upstream_hops(post_public, local_gw).is_empty());

    // 5. Corporate / ISP-private multi-hop WAN (all 4 hops RFC 1918): MUST refuse upstream probing!
    let corp_wan = "\
 1:  10.1.0.1        1.0ms
 2:  10.2.0.1        2.0ms
 3:  10.3.0.1        3.0ms
 4:  10.4.0.1        4.0ms
";
    assert!(
        parse_private_upstream_hops(corp_wan, Ipv4Addr::new(10, 1, 0, 1)).is_empty(),
        "must refuse 4-hop corporate RFC1918 WAN"
    );

    // 6. ISP HTTP banner vendor inference (Bell Giga Hub / Rogers Ignite / Arris)
    let bell_http = "HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.55\r\n\r\n<html><title>Bell Giga Hub</title></html>";
    let parsed_bell = parse_http_response(bell_http, 80).unwrap();
    assert_eq!(parsed_bell.inferred_vendor.as_deref(), Some("Bell"));
}

#[test]
fn redteam_ssdp_location_refuses_ssrf_and_extracts_household_appliances() {
    use hearth_radar::lan::{
        parse_ssdp_device_xml, parse_ssdp_response, validate_ssdp_location,
    };

    let sender = Ipv4Addr::new(192, 168, 1, 55);

    // 1. Valid LAN SSDP LOCATION pointing back to the exact RFC 1918 sender is accepted.
    assert_eq!(
        validate_ssdp_location("http://192.168.1.55:8060/dial/dd.xml", sender),
        Some((sender, 8060, "/dial/dd.xml".to_string()))
    );

    // 2. SSRF attacks via poisoned SSDP LOCATION headers MUST ALL be rejected!
    let evil_locations = [
        "http://169.254.169.254/latest/meta-data/",     // Cloud metadata SSRF
        "http://127.0.0.1:8080/api/snapshot",           // Loopback Hearth dashboard SSRF
        "http://192.168.1.1/admin/reboot",              // Cross-LAN host redirect (mismatch sender)
        "http://203.0.113.10/evil.xml",                 // Public internet redirect
        "http://rebind.attacker.example/desc.xml",      // DNS name (DNS rebinding vector)
        "https://192.168.1.55/desc.xml",                // Non-http scheme
        "file:///etc/passwd",                           // Local file scheme
        "http://user:pass@192.168.1.55/desc.xml",       // Embedded credentials
        "http://192.168.1.55/desc.xml\r\nX-Evil: 1",    // CRLF header smuggling
    ];
    for loc in evil_locations {
        assert!(
            validate_ssdp_location(loc, sender).is_none(),
            "SSDP SSRF must reject {loc:?}"
        );
    }

    // 3. Parse real-world SSDP UDP response + Samsung/LG/Roku/Bosch device XML
    let ssdp_pkt = concat!(
        "HTTP/1.1 200 OK\r\n",
        "CACHE-CONTROL: max-age=1800\r\n",
        "LOCATION: http://192.168.1.55:9197/dmr\r\n",
        "SERVER: Linux/4.14 UPnP/1.1 Samsung-Tizen/7.0.1\r\n",
        "ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
    );
    let (loc, srv) = parse_ssdp_response(ssdp_pkt);
    assert_eq!(loc.as_deref(), Some("http://192.168.1.55:9197/dmr"));
    assert_eq!(srv.as_deref(), Some("Linux/4.14 UPnP/1.1 Samsung-Tizen/7.0.1"));

    let tv_xml = concat!(
        "<root><device>",
        "<friendlyName>Living Room Samsung QN90C</friendlyName>",
        "<manufacturer>Samsung Electronics</manufacturer>",
        "<modelName>QN65QN90C</modelName>",
        "<modelNumber>QN90C</modelNumber>",
        "</device></root>"
    );
    let tv = parse_ssdp_device_xml(tv_xml, srv.as_deref());
    assert_eq!(tv.friendly_name.as_deref(), Some("Living Room Samsung QN90C"));
    assert_eq!(tv.manufacturer.as_deref(), Some("Samsung Electronics"));
    assert_eq!(tv.model_name.as_deref(), Some("QN65QN90C"));
    assert_eq!(tv.firmware_version.as_deref(), Some("7.0.1"));

    // 4. Explicit <firmwareVersion> tag overrides generic SERVER header
    let cam_xml = concat!(
        "<root><device>",
        "<friendlyName>Nursery Monitor</friendlyName>",
        "<manufacturer>VTech</manufacturer>",
        "<modelName>VM901</modelName>",
        "<firmwareVersion>1.2.4</firmwareVersion>",
        "</device></root>"
    );
    let cam = parse_ssdp_device_xml(cam_xml, Some("Linux/3.10 UPnP/1.0"));
    assert_eq!(cam.manufacturer.as_deref(), Some("VTech"));
    assert_eq!(cam.model_name.as_deref(), Some("VM901"));
    assert_eq!(cam.firmware_version.as_deref(), Some("1.2.4"));
    assert_eq!(cam.kernel_version.as_deref(), Some("3.10"));
}

#[test]
fn redteam_fossil_parsers_detect_2008_routers_tls_ssh_smbv1_and_zbtlink() {
    use hearth_radar::fingerprint::{
        extract_linux_kernel_version, parse_smbv1_negotiate_response,
        parse_ssh_kexinit_is_legacy_only, parse_tls_server_records, parse_x509_cert_fossils,
    };

    // 1. 2008 HTTP router with RomPager + Last-Modified from 2008
    let old_http = concat!(
        "HTTP/1.0 200 OK\r\n",
        "Server: RomPager/4.07 UPnP/1.0\r\n",
        "Last-Modified: Thu, 14 Aug 2008 09:12:00 GMT\r\n\r\n",
        "<html><title>Linksys WRT54G</title></html>"
    );
    let parsed_old = parse_http_response(old_http, 80).unwrap();
    assert_eq!(parsed_old.service.as_ref().unwrap().product, "rompager");
    assert_eq!(parsed_old.build_year, Some(2008));

    // 2. Zbtlink / Wiflyer white-label router HTTP detection vs clean OpenWrt LuCI detection
    let wiflyer_http = "HTTP/1.1 200 OK\r\nServer: uhttpd\r\n\r\n<title>Wiflyer WE826 Router</title>";
    let parsed_zbt = parse_http_response(wiflyer_http, 80).unwrap();
    assert_eq!(parsed_zbt.inferred_vendor.as_deref(), Some("Zbtlink"));
    assert_eq!(parsed_zbt.inferred_os_family, None);

    let openwrt_http = "HTTP/1.1 200 OK\r\nServer: uhttpd\r\n\r\n<title>OpenWrt - LuCI</title>";
    let parsed_owrt = parse_http_response(openwrt_http, 80).unwrap();
    assert_eq!(parsed_owrt.inferred_os_family.as_deref(), Some("openwrt"));

    // 3. UPnP Linux kernel extraction
    assert_eq!(
        extract_linux_kernel_version("Linux/2.6.36 UPnP/1.1 MiniUPnPd/1.6").as_deref(),
        Some("2.6.36")
    );

    // 4. SSH_MSG_KEXINIT legacy-only vs modern KEX detection
    fn build_kexinit(kex_csv: &str) -> Vec<u8> {
        let mut pkt = Vec::new();
        let kex_b = kex_csv.as_bytes();
        let payload_len = 1 + 1 + 16 + 4 + kex_b.len();
        pkt.extend_from_slice(&(payload_len as u32).to_be_bytes());
        pkt.push(0); // padding_length
        pkt.push(20); // SSH_MSG_KEXINIT
        pkt.extend_from_slice(&[0x11; 16]); // cookie
        pkt.extend_from_slice(&(kex_b.len() as u32).to_be_bytes());
        pkt.extend_from_slice(kex_b);
        pkt
    }
    assert!(parse_ssh_kexinit_is_legacy_only(&build_kexinit(
        "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1"
    )));
    assert!(!parse_ssh_kexinit_is_legacy_only(&build_kexinit(
        "curve25519-sha256,diffie-hellman-group14-sha1"
    )));

    // 5. Synthetic TLS 1.0 ServerHello + 2009 SHA-1 RSA-1024 DER Certificate
    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(val);
        out
    }
    let sha1_rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05]);
    let sig_alg = der_tlv(0x30, &sha1_rsa_oid);
    let serial = der_tlv(0x02, &[0x01]);
    let issuer = der_tlv(0x30, &[]);
    let mut validity_body = der_tlv(0x17, b"090512000000Z"); // 2009 UTCTime
    validity_body.extend_from_slice(&der_tlv(0x17, b"190512000000Z"));
    let validity = der_tlv(0x30, &validity_body);
    let subject = der_tlv(0x30, &[]);
    // RSA-1024 SubjectPublicKeyInfo (128-byte positive unsigned modulus -> leading 0x00 in DER INTEGER)
    let rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]);
    let spki_alg = der_tlv(0x30, &rsa_oid);
    let mut mod_bytes = vec![0x00];
    mod_bytes.extend_from_slice(&[0xAB; 128]);
    let mut rsa_pub_body = der_tlv(0x02, &mod_bytes);
    rsa_pub_body.extend_from_slice(&der_tlv(0x02, &[0x01, 0x00, 0x01]));
    let mut bit_val = vec![0x00]; // 0 unused bits
    bit_val.extend_from_slice(&der_tlv(0x30, &rsa_pub_body));
    let mut spki_body = spki_alg;
    spki_body.extend_from_slice(&der_tlv(0x03, &bit_val));
    let spki = der_tlv(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject);
    tbs_body.extend_from_slice(&spki);
    let mut cert_body = der_tlv(0x30, &tbs_body);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02, 0x03]));
    let cert_der = der_tlv(0x30, &cert_body);

    // Build TLS record containing ServerHello (TLS 1.0 = 0x0301) + Certificate
    let sh_body = [0x03, 0x01, 0x00, 0x00];
    let mut hs = vec![0x02, 0x00, 0x00, sh_body.len() as u8];
    hs.extend_from_slice(&sh_body);
    let list_len = 3 + cert_der.len();
    let clen = cert_der.len();
    let cert_msg_len = 3 + list_len;
    hs.extend_from_slice(&[
        0x0B,
        (cert_msg_len >> 16) as u8,
        (cert_msg_len >> 8) as u8,
        cert_msg_len as u8,
        (list_len >> 16) as u8,
        (list_len >> 8) as u8,
        list_len as u8,
        (clen >> 16) as u8,
        (clen >> 8) as u8,
        clen as u8,
    ]);
    hs.extend_from_slice(&cert_der);
    let mut tls_rec = vec![0x16, 0x03, 0x01, (hs.len() >> 8) as u8, hs.len() as u8];
    tls_rec.extend_from_slice(&hs);

    let tls = parse_tls_server_records(&tls_rec);
    assert!(tls.legacy_signals.contains(&"tls_1_0".to_string()));
    assert!(tls.legacy_signals.contains(&"cert_sha1".to_string()));
    assert!(tls.legacy_signals.contains(&"cert_rsa_1024".to_string()));
    assert_eq!(tls.cert_not_before_year, Some(2009));

    // Truncated/corrupt DER must never panic
    assert_eq!(parse_x509_cert_fossils(&[0x30, 0x82, 0xFF, 0xFF]).cert_not_before_year, None);

    // 6. SMBv1 negotiate accept vs dialect rejected (0xFFFF)
    let mut smb_ok = vec![0u8; 42];
    smb_ok[4..8].copy_from_slice(b"\xFFSMB");
    smb_ok[8] = 0x72;
    smb_ok[36] = 17; // WordCount
    smb_ok[37..39].copy_from_slice(&0u16.to_le_bytes()); // Dialect 0 accepted
    assert!(parse_smbv1_negotiate_response(&smb_ok));

    let mut smb_rej = smb_ok.clone();
    smb_rej[37..39].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert!(!parse_smbv1_negotiate_response(&smb_rej));
}

#[test]
fn redteam_parser_fuzz_smoke_never_panics_on_hostile_binary_or_xml_inputs() {
    use hearth_radar::fingerprint::{
        parse_dns_txt_answer, parse_http_response, parse_rtsp_response,
        parse_smbv1_negotiate_response, parse_ssh_kexinit_is_legacy_only,
        parse_tls_server_records, parse_upnp_port_mapping_xml, parse_upnp_root_desc,
        parse_x509_cert_fossils,
    };
    use hearth_radar::lan::{parse_ssdp_device_xml, parse_ssdp_response, validate_ssdp_location};

    // Deterministic corpus of hostile binary & text edge cases (truncated lengths, huge ASN.1
    // length fields, DNS compression pointer loops, XML bombs, NUL/CRLF smuggling, all-0xFF).
    let huge_xml = format!("<root>{}</root>", "<friendlyName>".repeat(500));
    let dns_loop = [
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x10, 0x00, 0x03, 0xC0, 0x0C, 0x00, 0x10, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02,
        0xFF, 0xFF,
    ];
    let bad_der_len = [0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0x17, 0xFF, 0x30, 0x39];
    let bad_ssh_len = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x14, 0x00, 0x00];
    let all_ff = vec![0xFFu8; 512];
    let all_zero = vec![0x00u8; 512];

    let binary_cases: &[&[u8]] = &[
        b"",
        b"\x16\x03\x01\xff\xff",
        &dns_loop,
        &bad_der_len,
        &bad_ssh_len,
        &all_ff,
        &all_zero,
        huge_xml.as_bytes(),
    ];

    for bytes in binary_cases {
        let _ = parse_tls_server_records(bytes);
        let _ = parse_x509_cert_fossils(bytes);
        let _ = parse_ssh_kexinit_is_legacy_only(bytes);
        let _ = parse_dns_txt_answer(bytes, 0x1234);
        let _ = parse_smbv1_negotiate_response(bytes);

        let s = String::from_utf8_lossy(bytes);
        let _ = parse_ssdp_response(&s);
        let _ = validate_ssdp_location(&s, Ipv4Addr::new(192, 168, 1, 10));
        let _ = parse_ssdp_device_xml(&s, Some(&s));
        let _ = parse_http_response(&s, 80);
        let _ = parse_rtsp_response(&s, 554);
        let _ = parse_upnp_root_desc(&s);
        let _ = parse_upnp_port_mapping_xml(&s);
    }
}
