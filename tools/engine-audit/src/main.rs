//! Generate synthetic configurations using the application's production generators.

#[path = "../../../src-tauri/src/vpn.rs"]
mod vpn;
#[path = "../../../src-tauri/src/vpn_xray.rs"]
mod vpn_xray;

use std::error::Error;
use std::fs;
use std::path::Path;
use vpn::{generate_singbox_config, generate_singbox_xray_tun_router_config};
use vpn::{parse_proxy_uri, parse_vless_uri, RoutePolicy, VpnMode};
use vpn_xray::generate_xray_config;

fn write_config(directory: &Path, name: &str, value: &serde_json::Value) -> Result<(), Box<dyn Error>> {
    let path = directory.join(name);
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let output = std::env::args_os()
        .nth(1)
        .ok_or("usage: e13vpn-engine-audit OUTPUT_DIRECTORY")?;
    let directory = Path::new(&output);
    fs::create_dir_all(directory)?;

    let selected_routes = vec!["example.com".to_string(), "203.0.113.0/24".to_string()];
    let selected_apps = vec!["example.exe".to_string()];
    let vless_uri = "vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?security=reality&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=abcd&sni=example.com#test";
    let vless = parse_proxy_uri(vless_uri)?;
    let naive = parse_proxy_uri("naive+https://test:password@example.com:443#test")?;
    let naive_uot = parse_proxy_uri("naive+https://test:password@example.com:443?uot=1#test")?;
    let xhttp_reality = parse_vless_uri("vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?type=xhttp&security=reality&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=abcd&sni=example.com#test")?;
    let xhttp_tls = parse_vless_uri("vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?type=xhttp&security=tls&sni=example.com#test")?;

    write_config(
        directory,
        "singbox-vless-reality-proxy-bypass.json",
        &generate_singbox_config(&vless, &selected_routes, &selected_apps, &VpnMode::Proxy, &RoutePolicy::Bypass, 2080, "test-secret"),
    )?;
    write_config(
        directory,
        "singbox-vless-reality-tun-only-vpn.json",
        &generate_singbox_config(&vless, &selected_routes, &selected_apps, &VpnMode::Tun, &RoutePolicy::OnlyVpn, 2080, "test-secret"),
    )?;
    write_config(
        directory,
        "singbox-naive-proxy-bypass.json",
        &generate_singbox_config(&naive, &selected_routes, &selected_apps, &VpnMode::Proxy, &RoutePolicy::Bypass, 2080, "test-secret"),
    )?;
    write_config(
        directory,
        "singbox-naive-proxy-uot-only-vpn.json",
        &generate_singbox_config(&naive_uot, &selected_routes, &selected_apps, &VpnMode::Proxy, &RoutePolicy::OnlyVpn, 2080, "test-secret"),
    )?;
    write_config(
        directory,
        "singbox-naive-tun-bypass.json",
        &generate_singbox_config(&naive, &selected_routes, &selected_apps, &VpnMode::Tun, &RoutePolicy::Bypass, 2080, "test-secret"),
    )?;
    write_config(
        directory,
        "singbox-naive-tun-uot-only-vpn.json",
        &generate_singbox_config(&naive_uot, &selected_routes, &selected_apps, &VpnMode::Tun, &RoutePolicy::OnlyVpn, 2080, "test-secret"),
    )?;
    write_config(
        directory,
        "singbox-xray-tun-router-bypass.json",
        &generate_singbox_xray_tun_router_config(&selected_routes, &selected_apps, "203.0.113.1", &RoutePolicy::Bypass, 2081),
    )?;
    write_config(
        directory,
        "singbox-xray-tun-router-only-vpn.json",
        &generate_singbox_xray_tun_router_config(&selected_routes, &selected_apps, "203.0.113.1", &RoutePolicy::OnlyVpn, 2081),
    )?;
    write_config(
        directory,
        "xray-xhttp-reality-proxy-bypass.json",
        &generate_xray_config(&xhttp_reality, &selected_routes, &selected_apps, &VpnMode::Proxy, &RoutePolicy::Bypass, 2080),
    )?;
    write_config(
        directory,
        "xray-xhttp-reality-tun-only-vpn.json",
        &generate_xray_config(&xhttp_reality, &selected_routes, &selected_apps, &VpnMode::Tun, &RoutePolicy::OnlyVpn, 2080),
    )?;
    write_config(
        directory,
        "xray-xhttp-tls-proxy-only-vpn.json",
        &generate_xray_config(&xhttp_tls, &selected_routes, &selected_apps, &VpnMode::Proxy, &RoutePolicy::OnlyVpn, 2080),
    )?;
    write_config(
        directory,
        "xray-xhttp-tls-tun-bypass.json",
        &generate_xray_config(&xhttp_tls, &selected_routes, &selected_apps, &VpnMode::Tun, &RoutePolicy::Bypass, 2080),
    )?;

    let naive_quic =
        parse_proxy_uri("naive+quic://test:password@example.com:443#test")?;
    let naive_quic_uot =
        parse_proxy_uri("naive+quic://test:password@example.com:443?uot=1#test")?;
    let vless_ws = parse_proxy_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?type=ws&security=tls&sni=example.com&path=%2Fws#test",
    )?;
    let vless_grpc = parse_proxy_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?type=grpc&security=tls&sni=example.com&serviceName=test#test",
    )?;
    for (name, params, mode, policy) in [
        ("singbox-naive-quic-proxy.json", &naive_quic, VpnMode::Proxy, RoutePolicy::Bypass),
        ("singbox-naive-quic-tun-uot.json", &naive_quic_uot, VpnMode::Tun, RoutePolicy::OnlyVpn),
        ("singbox-vless-ws-proxy.json", &vless_ws, VpnMode::Proxy, RoutePolicy::Bypass),
        ("singbox-vless-grpc-tun.json", &vless_grpc, VpnMode::Tun, RoutePolicy::OnlyVpn),
    ] {
        let config = generate_singbox_config(
            params, &selected_routes, &selected_apps, &mode, &policy, 2080, "test-secret",
        );
        write_config(directory, name, &config)?;
    }

    Ok(())
}
