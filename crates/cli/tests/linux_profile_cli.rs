//! Real Linux CLI consumers against a temporary vault and a stopped fake daemon.
#![cfg(all(target_os = "linux", not(feature = "macos-cli")))]

use net_manager_core::config_vault::ConfigVault;
use net_manager_core::daemon_protocol::{
    encode_line, method, AlwaysOnKind, AlwaysOnListResult, ErrorCode, HelloResult, RequestFrame,
    ResponseFrame, PROTOCOL_VERSION, SOCKET_ENV,
};
use net_manager_core::models::{
    NamedProxyExit, Profile, ProxyTarget, RoutingPolicy, RoutingRule, RoutingTarget, ServiceCheck,
    TunnelRole, XrayMode,
};
use net_manager_core::profiles::ProfileStore;
use net_manager_core::subscription::{self, ResponseMeta, SubscriptionImport};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const PROFILE_ID: &str = "saved-subscription";
const URL: &str =
    "https://subscription.invalid/device/fixture-subscription-token?auth=fixture-query-token";
const HWID: &str = "original-fixture-hwid-97c82d18";
const FIRST: &str = "vless://11111111-2222-4333-8444-555555555555@first.invalid:443?type=tcp&security=tls&sni=first.invalid#First";
const SECOND: &str = "vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@second.invalid:443?type=tcp&security=tls&sni=second.invalid#Second";

struct Sandbox {
    dir: tempfile::TempDir,
    stop: Arc<AtomicBool>,
    daemon: Option<JoinHandle<()>>,
    runtime: Option<RuntimeChild>,
}

struct RuntimeChild(Child);
impl Drop for RuntimeChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "Timed out waiting for the isolated user runtime"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let daemon = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() != 0 {
                    let request: RequestFrame = serde_json::from_str(&line).unwrap();
                    // Only read-only stopped-state guards are allowed in this fixture.
                    let response = match request.method.as_str() {
                        method::HELLO => ResponseFrame::ok(
                            request.id,
                            serde_json::to_value(HelloResult {
                                protocol: PROTOCOL_VERSION,
                                daemon_version: net_manager_core::VERSION.into(),
                                uid: unsafe { libc::geteuid() },
                                capabilities: method::CAPABILITIES
                                    .iter()
                                    .map(|name| (*name).into())
                                    .collect(),
                                tools: Default::default(),
                            })
                            .unwrap(),
                        ),
                        method::XRAY_STATUS | method::MIHOMO_STATUS => ResponseFrame::ok(
                            request.id,
                            json!({
                                "profileId": request.params["profileId"],
                                "state": "stopped",
                                "interfaceName": null,
                                "dnsApplied": false,
                                "ipv4Covered": false,
                                "ipv6Covered": false,
                            }),
                        ),
                        method::ALWAYS_ON_LIST => ResponseFrame::ok(
                            request.id,
                            serde_json::to_value(AlwaysOnListResult {
                                profiles: Vec::new(),
                                paused: false,
                                supported_kinds: vec![
                                    AlwaysOnKind::WireGuard,
                                    AlwaysOnKind::StaticRoutes,
                                    AlwaysOnKind::XrayTun,
                                    AlwaysOnKind::MihomoTun,
                                ],
                            })
                            .unwrap(),
                        ),
                        _ => ResponseFrame::error(
                            request.id,
                            ErrorCode::NotAuthorized,
                            "Fixture permits read-only guards only",
                        ),
                    };
                    stream.write_all(&encode_line(&response).unwrap()).unwrap();
                    line.clear();
                }
            }
        });
        let mut sandbox = Self {
            dir,
            stop,
            daemon: Some(daemon),
            runtime: None,
        };
        let mut runtime = RuntimeChild(
            sandbox
                .command()
                .arg("serve")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        wait_until(|| {
            assert!(
                runtime.0.try_wait().unwrap().is_none(),
                "Isolated netorch serve exited"
            );
            fs::read_dir(sandbox.dir.path().join("netorch"))
                .ok()
                .is_some_and(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .any(|entry| entry.path().join("runtime.sock").exists())
                })
        });
        sandbox.runtime = Some(runtime);
        sandbox
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn store(&self) -> ProfileStore {
        ProfileStore::new(self.root().join("profiles.json"))
    }

    fn vault(&self) -> ConfigVault {
        ConfigVault::new(self.root().join("configs"))
    }

    fn file(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_netorch"));
        command
            .arg("--data-dir")
            .arg(self.root())
            .env("HOME", self.dir.path())
            .env("XDG_DATA_HOME", self.dir.path().join("xdg-data"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("xdg-config"))
            .env("XDG_CACHE_HOME", self.dir.path().join("xdg-cache"))
            .env("XDG_STATE_HOME", self.dir.path().join("xdg-state"))
            .env("XDG_RUNTIME_DIR", self.dir.path())
            .env(SOCKET_ENV, self.dir.path().join("daemon.sock"))
            .env(
                "NETORCH_HELPER_SOCKET",
                self.dir.path().join("missing-helper.sock"),
            )
            .env_remove("SUDO_UID")
            .env_remove("SUDO_USER");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> Output {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            combined(&output)
        );
        output
    }

    fn profile(&self, id: &str) -> Profile {
        self.store()
            .load()
            .unwrap()
            .profiles
            .into_iter()
            .find(|p| p.id == id)
            .unwrap()
    }

    fn seed(&self) -> Profile {
        let imported = subscription::import_body(
            &self.vault(),
            &self.store(),
            &SubscriptionImport {
                id: PROFILE_ID,
                url: URL,
                hwid: HWID,
                name: "Saved subscription",
                refresh_interval_minutes: Some(60),
            },
            &format!("{FIRST}\n{SECOND}\n"),
            ResponseMeta::default(),
            net_manager_core::models::XrayMode::platform_default(),
            |_| true,
        )
        .unwrap();
        assert!(imported.errors.is_empty());
        let key = self
            .vault()
            .read_subscription_endpoints(PROFILE_ID)
            .unwrap()[0]
            .id
            .clone();
        let mut profile = self.profile(PROFILE_ID);
        profile.xray_mode = XrayMode::Tun;
        profile.private_lan_direct = true;
        profile.xray_split_default = true;
        profile.xray_quic_reject = true;
        profile.xray_tun_mtu = Some(1360);
        profile.routing = RoutingPolicy {
            base: vec![RoutingRule {
                selectors: vec!["domain:office.invalid".into()],
                target: RoutingTarget::Direct,
                port: None,
                network: None,
            }],
            user: vec![RoutingRule {
                selectors: vec!["domain:pinned.invalid".into()],
                target: RoutingTarget::Node {
                    endpoint_key: key.clone(),
                    missing: false,
                },
                port: None,
                network: None,
            }],
        };
        profile.xray_service_checks = vec![ServiceCheck {
            id: "fixture-check".into(),
            name: "Fixture health".into(),
            url: "https://health.invalid/check?token=fixture-check-token".into(),
            endpoint_key: key.clone(),
            background: false,
        }];
        profile.xray_proxy_exits = vec![NamedProxyExit {
            name: "office".into(),
            target: ProxyTarget::Node { endpoint_key: key },
            no_proxy: vec!["localhost".into()],
        }];
        self.store().upsert(profile.clone()).unwrap();
        self.store()
            .upsert(Profile {
                id: "untouched".into(),
                name: "Unrelated profile".into(),
                ..Profile::default()
            })
            .unwrap();
        profile
    }

    fn edit(&self, patch: Value) -> Output {
        let file = self.file("patch.json", serde_json::to_vec(&patch).unwrap());
        self.run(&[
            "profile",
            "edit",
            PROFILE_ID,
            "--file",
            file.to_str().unwrap(),
        ])
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        drop(self.runtime.take());
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(self.dir.path().join("daemon.sock"));
        self.daemon.take().unwrap().join().unwrap();
    }
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_redacted(output: &Output) {
    let text = combined(output);
    for secret in [
        URL,
        HWID,
        FIRST,
        SECOND,
        "fixture-subscription-token",
        "fixture-query-token",
        "fixture-check-token",
        "11111111-2222-4333-8444-555555555555",
        "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "subscription.invalid",
        "first.invalid",
        "second.invalid",
        "vless://",
        "\"outbounds\"",
        "\"inbounds\"",
    ] {
        assert!(
            !text.contains(secret),
            "CLI output exposed fixture secret {secret:?}"
        );
    }
}

fn assert_private(path: &Path) {
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o077,
        0,
        "{} is accessible to other users",
        path.display()
    );
}

#[test]
fn native_subscription_reuses_registered_identity_and_remains_editable() {
    let sandbox = Sandbox::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = sandbox.file(
        "native-url.txt",
        format!("http://{}/subscription", listener.local_addr().unwrap()),
    );
    let hwid = sandbox.file("native-hwid.txt", HWID);
    let provider = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(stream) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut registered = false;
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            registered |= line.trim().eq_ignore_ascii_case(&format!("x-hwid: {HWID}"));
        }
        let (status, body) = if registered {
            (
                "200 OK",
                r#"{"proxies":[],"proxy-groups":[{"name":"Auto","type":"select","proxies":["DIRECT","REJECT"]}],"rules":["MATCH,Auto"]}"#,
            )
        } else {
            ("403 Forbidden", "Device limit reached")
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    sandbox.ok(&[
        "profile",
        "mihomo",
        "import",
        "--url-file",
        url.to_str().unwrap(),
        "--hwid-file",
        hwid.to_str().unwrap(),
        "--name",
        "Native subscription",
    ]);
    provider.join().unwrap();
    let patch = sandbox.file("native-selection.json", r#"{"mihomo":{"mode":"tun","entryGroup":"Auto","mixedPort":null,"groupSelections":{"Auto":"REJECT"}}}"#);
    sandbox.ok(&[
        "profile",
        "edit",
        "Native subscription",
        "--file",
        patch.to_str().unwrap(),
    ]);
    let result = sandbox.ok(&[
        "--json",
        "profile",
        "mihomo",
        "groups",
        "Native subscription",
    ]);
    let groups: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(groups[0]["selected"], "REJECT");
}

#[test]
fn cached_subscription_import_preserves_original_hwid_and_only_valid_endpoints() {
    let sandbox = Sandbox::new();
    let url = sandbox.file("url.txt", format!("{URL}\n"));
    let hwid = sandbox.file("hwid.txt", format!("{HWID}\n"));
    let cache = sandbox.file(
        "nodes.txt",
        format!("vless://malformed\n{FIRST}\nss://unsupported-fixture\n{SECOND}\n"),
    );
    let output = sandbox.ok(&[
        "subscription",
        "import",
        "--url-file",
        url.to_str().unwrap(),
        "--hwid-file",
        hwid.to_str().unwrap(),
        "--cache-file",
        cache.to_str().unwrap(),
        "--name",
        "Offline subscription",
    ]);
    assert_redacted(&output);
    let document = sandbox.store().load().unwrap();
    assert_eq!(document.profiles.len(), 1);
    let profile = &document.profiles[0];
    assert_eq!(profile.name, "Offline subscription");
    let meta = profile.subscription.as_ref().unwrap();
    assert_eq!(meta.url, URL);
    assert_eq!(meta.hwid, HWID);
    assert_eq!(meta.endpoint_count, 2);
    let endpoints = sandbox
        .vault()
        .read_subscription_endpoints(&profile.id)
        .unwrap();
    assert_eq!(
        endpoints.iter().map(|e| e.url.as_str()).collect::<Vec<_>>(),
        [FIRST, SECOND]
    );
    assert_eq!(meta.active_key.as_deref(), Some(endpoints[0].id.as_str()));
    let config: Value = serde_json::from_slice(&fs::read(&profile.config_path).unwrap()).unwrap();
    assert_eq!(
        config["outbounds"][0]["settings"]["vnext"][0]["address"],
        "first.invalid"
    );
    assert_eq!(
        config["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"],
        "11111111-2222-4333-8444-555555555555"
    );
    assert!(sandbox
        .vault()
        .is_managed_profile_path(&profile.id, &profile.config_path));
    for path in [
        sandbox.root(),
        sandbox.root().join("profiles.json"),
        sandbox.vault().root().to_path_buf(),
        profile.config_path.clone(),
        profile.config_path.parent().unwrap().to_path_buf(),
        sandbox.vault().root().join(&profile.id),
        sandbox
            .vault()
            .root()
            .join(&profile.id)
            .join("subscription.json"),
    ] {
        assert_private(&path);
    }
}

#[test]
fn profile_show_redacts_subscription_credentials_and_raw_config_in_text_and_json() {
    let sandbox = Sandbox::new();
    let profile = sandbox.seed();
    let before = fs::read(sandbox.root().join("profiles.json")).unwrap();
    for args in [
        vec!["profile", "show", PROFILE_ID],
        vec!["--json", "profile", "show", PROFILE_ID],
    ] {
        let output = sandbox.ok(&args);
        assert_redacted(&output);
        assert!(!combined(&output).contains(profile.config_path.to_str().unwrap()));
        if args[0] == "--json" {
            let shown: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(shown["id"], PROFILE_ID);
            assert_eq!(shown["name"], "Saved subscription");
        } else {
            assert!(String::from_utf8_lossy(&output.stdout).contains("Saved subscription"));
        }
    }
    assert_eq!(
        fs::read(sandbox.root().join("profiles.json")).unwrap(),
        before
    );
}

#[test]
fn route_edits_persist_ordered_user_overrides_and_layer_moves_without_replacing_base() {
    let sandbox = Sandbox::new();
    sandbox.seed();
    sandbox.ok(&[
        "route",
        "add",
        PROFILE_ID,
        "--proxy",
        "domain:override.invalid",
    ]);
    sandbox.ok(&[
        "route",
        "add",
        PROFILE_ID,
        "--block",
        "domain:blocked.invalid",
    ]);
    sandbox.ok(&["route", "move", PROFILE_ID, "--layer", "user", "3", "2"]);
    sandbox.ok(&[
        "route", "layer", PROFILE_ID, "2", "--from", "user", "--to", "base",
    ]);

    let output = sandbox.ok(&["--json", "route", "show", PROFILE_ID]);
    let shown: Value = serde_json::from_slice(&output.stdout).unwrap();
    let shown = &shown[0];
    assert_eq!(
        shown["routing"]["base"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["selectors"][0].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["domain:office.invalid", "domain:blocked.invalid"]
    );
    assert_eq!(
        shown["routing"]["user"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["selectors"][0].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["domain:pinned.invalid", "domain:override.invalid"]
    );
    // Source is represented by membership in the separate ordered layers.
    assert_eq!(shown["routing"]["base"][1]["target"]["kind"], "block");
    assert_eq!(shown["routing"]["user"][1]["target"]["kind"], "proxy");

    let stored = sandbox.profile(PROFILE_ID);
    assert_eq!(stored.routing.base.len(), 2);
    assert_eq!(stored.routing.user.len(), 2);
    assert_eq!(stored.routing.base[0].selectors, ["domain:office.invalid"]);
    assert_eq!(stored.routing.base[1].selectors, ["domain:blocked.invalid"]);
    assert_eq!(stored.routing.user[0].selectors, ["domain:pinned.invalid"]);
    assert_eq!(
        stored.routing.user[1].selectors,
        ["domain:override.invalid"]
    );
}

#[test]
fn migrate_apply_replaces_imported_base_and_preserves_user_overrides() {
    let sandbox = Sandbox::new();
    let profile = sandbox.seed();
    sandbox.ok(&[
        "route",
        "add",
        PROFILE_ID,
        "--proxy",
        "domain:first-override.invalid",
    ]);
    sandbox.ok(&[
        "route",
        "add",
        PROFILE_ID,
        "--block",
        "domain:second-override.invalid",
    ]);
    let before = sandbox.profile(PROFILE_ID);
    let source = sandbox.file(
        "standalone-xray.json",
        r#"{
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {
                "rules": [
                    {"type": "field", "domain": ["domain:from-file.invalid"], "outboundTag": "direct"}
                ]
            }
        }"#,
    );
    sandbox.ok(&[
        "migrate",
        "apply",
        PROFILE_ID,
        "--from",
        source.to_str().unwrap(),
    ]);

    let migrated = sandbox.profile(PROFILE_ID);
    assert_ne!(migrated.routing.base, before.routing.base);
    assert_eq!(
        migrated.routing.base[0].selectors,
        ["domain:from-file.invalid"]
    );
    assert_eq!(migrated.routing.user, before.routing.user);
    assert_eq!(migrated.routing.user.len(), 3);
    assert_eq!(migrated.routing.base[0].target, RoutingTarget::Direct);
    assert_eq!(profile.routing.base[0].selectors, ["domain:office.invalid"]);
}

#[test]
fn profile_partial_edit_preserves_canonical_subscription_pins_checks_and_named_exits() {
    let sandbox = Sandbox::new();
    let mut expected = sandbox.seed();
    let mut document = sandbox.store().load().unwrap();
    let config = fs::read(&expected.config_path).unwrap();
    let endpoints = sandbox
        .vault()
        .read_subscription_endpoints(PROFILE_ID)
        .unwrap();
    let output = sandbox.edit(json!({"name": "Renamed offline", "autoConnect": true}));
    assert!(
        output.status.success(),
        "partial edit failed: {}",
        combined(&output)
    );
    assert_redacted(&output);
    expected.name = "Renamed offline".into();
    expected.auto_connect = true;
    *document
        .profiles
        .iter_mut()
        .find(|p| p.id == PROFILE_ID)
        .unwrap() = expected.clone();
    assert_eq!(sandbox.store().load().unwrap(), document);
    assert_eq!(fs::read(&expected.config_path).unwrap(), config);
    assert_eq!(
        sandbox
            .vault()
            .read_subscription_endpoints(PROFILE_ID)
            .unwrap(),
        endpoints
    );
}

#[test]
fn profile_role_edits_validate_the_merged_profile_and_reject_atomically() {
    let sandbox = Sandbox::new();
    sandbox.seed();
    let output = sandbox.edit(json!({
        "tunnelRole": "secondary", "tunnelNetworks": ["10.42.0.0/16", "fd42::/64"],
        "tunnelDnsDomains": ["corp.invalid"],
    }));
    assert!(
        output.status.success(),
        "valid secondary edit failed: {}",
        combined(&output)
    );
    let profile = sandbox.profile(PROFILE_ID);
    assert_eq!(profile.tunnel_role, TunnelRole::Secondary);
    assert_eq!(
        profile
            .tunnel_networks
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.42.0.0/16", "fd42::/64"]
    );
    assert_eq!(profile.tunnel_dns_domains, ["corp.invalid"]);
    let before = fs::read(sandbox.root().join("profiles.json")).unwrap();
    let config = fs::read(&profile.config_path).unwrap();
    let endpoints = sandbox
        .vault()
        .read_subscription_endpoints(PROFILE_ID)
        .unwrap();
    for invalid in [
        json!({"name": "Must not commit", "tunnelNetworks": []}),
        json!({"name": "Must not commit", "tunnelNetworks": ["0.0.0.0/0"]}),
        json!({"name": "Must not commit", "tunnelNetworks": ["::/0"]}),
        json!({"name": "Must not commit", "tunnelNetworks": ["not-a-network"]}),
        json!({"name": "Must not commit", "tunnelDnsDomains": ["https://bad.invalid/path"]}),
    ] {
        let output = sandbox.edit(invalid);
        assert!(
            !output.status.success(),
            "invalid secondary patch was saved"
        );
        assert_redacted(&output);
        assert_eq!(
            fs::read(sandbox.root().join("profiles.json")).unwrap(),
            before
        );
        assert_eq!(fs::read(&profile.config_path).unwrap(), config);
        assert_eq!(
            sandbox
                .vault()
                .read_subscription_endpoints(PROFILE_ID)
                .unwrap(),
            endpoints
        );
    }
}

fn pending_http(listener: &TcpListener) -> TcpStream {
    let mut stream = None;
    wait_until(|| match listener.accept() {
        Ok((accepted, _)) => {
            stream = Some(accepted);
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
        Err(error) => panic!("Local subscription fixture failed: {error}"),
    });
    let stream = stream.unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    loop {
        let mut header = String::new();
        assert_ne!(reader.read_line(&mut header).unwrap(), 0);
        if header == "\r\n" {
            break;
        }
    }
    stream
}

#[test]
fn serve_refreshes_without_gui_preserves_failed_catalog_and_excludes_concurrent_refresh() {
    let sandbox = Sandbox::new();
    let mut profile = sandbox.seed();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let meta = profile.subscription.as_mut().unwrap();
    meta.url = format!("http://{}/subscription", listener.local_addr().unwrap());
    meta.last_refresh_at_unix = Some(1);
    sandbox.store().upsert(profile).unwrap();

    sandbox.ok(&["subscription", "interval", PROFILE_ID, "15"]);
    let mut pending = pending_http(&listener);
    sandbox.ok(&[
        "route",
        "add",
        PROFILE_ID,
        "--proxy",
        "domain:first-override.invalid",
    ]);
    sandbox.ok(&[
        "route",
        "add",
        PROFILE_ID,
        "--block",
        "domain:second-override.invalid",
    ]);
    let user_overrides = sandbox.profile(PROFILE_ID).routing.user;
    let base_before = sandbox.profile(PROFILE_ID).routing.base;
    assert_eq!(user_overrides.len(), 3);
    assert_eq!(
        sandbox.profile(PROFILE_ID).routing.base[0].selectors,
        ["domain:office.invalid"]
    );

    // Changing an interval is not a refresh attempt; only its outcome advances the clock.
    assert_eq!(
        sandbox
            .profile(PROFILE_ID)
            .subscription
            .unwrap()
            .last_refresh_at_unix,
        Some(1)
    );
    let cached = sandbox.file("manual-nodes.txt", FIRST);
    let concurrent = sandbox.run(&[
        "subscription",
        "refresh",
        PROFILE_ID,
        "--cache-file",
        cached.to_str().unwrap(),
    ]);
    assert!(!concurrent.status.success());
    assert!(combined(&concurrent).contains("already in progress"));
    let body = format!("{FIRST}\n");
    write!(
        pending,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    drop(pending);
    wait_until(|| {
        sandbox
            .profile(PROFILE_ID)
            .subscription
            .unwrap()
            .last_refresh_at_unix
            .is_some_and(|time| time > 1)
    });
    let refreshed = sandbox.profile(PROFILE_ID);
    assert_eq!(
        refreshed.subscription.as_ref().unwrap().last_refresh_error,
        None
    );
    assert_eq!(refreshed.routing.base, base_before);
    assert_eq!(refreshed.routing.user, user_overrides);
    assert_eq!(
        sandbox
            .vault()
            .read_subscription_endpoints(PROFILE_ID)
            .unwrap()
            .iter()
            .map(|endpoint| endpoint.url.as_str())
            .collect::<Vec<_>>(),
        [FIRST]
    );
    let config = fs::read(&refreshed.config_path).unwrap();

    let mut due = refreshed.clone();
    due.subscription.as_mut().unwrap().last_refresh_at_unix = Some(1);
    sandbox.store().upsert(due).unwrap();
    sandbox.ok(&["--json", "profile", "show", PROFILE_ID]);
    let mut pending = pending_http(&listener);
    let body = "fixture-private-provider-error";
    write!(
        pending,
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    drop(pending);
    wait_until(|| {
        sandbox
            .profile(PROFILE_ID)
            .subscription
            .unwrap()
            .last_refresh_error
            .is_some()
    });
    let failed = sandbox.profile(PROFILE_ID);
    assert!(
        failed
            .subscription
            .as_ref()
            .unwrap()
            .last_refresh_at_unix
            .unwrap()
            > 1
    );
    assert_eq!(failed.config_path, refreshed.config_path);
    assert_eq!(fs::read(&failed.config_path).unwrap(), config);
    assert_eq!(
        sandbox
            .vault()
            .read_subscription_endpoints(PROFILE_ID)
            .unwrap()
            .iter()
            .map(|endpoint| endpoint.url.as_str())
            .collect::<Vec<_>>(),
        [FIRST]
    );
    let output = sandbox.ok(&["--json", "profile", "show", PROFILE_ID]);
    let shown: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(shown["subscription"]["refreshIntervalMinutes"], 15);
    assert!(shown["subscription"]["lastRefreshAtUnix"].as_u64().unwrap() > 1);
    assert!(shown["subscription"]["lastRefreshError"].is_string());
    assert!(!combined(&output).contains(body));
    assert_redacted(&output);
}
