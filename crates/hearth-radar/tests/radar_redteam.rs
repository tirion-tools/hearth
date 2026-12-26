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
}
