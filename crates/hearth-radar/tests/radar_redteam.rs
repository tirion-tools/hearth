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
