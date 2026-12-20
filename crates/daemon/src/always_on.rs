use crate::core::DaemonCore;
use crate::validate::{validate_apply, validate_iface_name, validate_owner};
use crate::xray_process::{decode_geo_asset, write_private_file, MAX_GEO_ASSET_BYTES};
use base64::engine::general_purpose::STANDARD;
use net_manager_core::daemon_protocol::{AlwaysOnDefinition, XrayGeoAssets};
use net_manager_core::models::AppliedRoute;
use net_manager_core::wireguard_config::parse_wireguard_config;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const LEGACY_VERSION: u32 = 1;
const VERSION_WITH_GEO: u32 = 2;
const FILE: &str = "definitions.json";
const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 32;
const MAX_GEO_BYTES_PER_UID: u64 = 256 * 1024 * 1024;
const GEO_FILES: [&str; 2] = ["geoip", "geosite"];

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct GeoFiles {
    slot: usize,
    sizes: [u64; 2],
}

struct PendingGeoFiles {
    files: GeoFiles,
    data: [Option<Vec<u8>>; 2],
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoredEntry {
    pub enabled: bool,
    pub definition: AlwaysOnDefinition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    geo_files: Option<GeoFiles>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlwaysOnDocument {
    version: u32,
    pub paused: bool,
    pub entries: Vec<StoredEntry>,
}

impl Default for AlwaysOnDocument {
    fn default() -> Self {
        Self {
            version: LEGACY_VERSION,
            paused: false,
            entries: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct AlwaysOnStore {
    root: PathBuf,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayReport {
    pub started: usize,
    pub already_active: usize,
    pub blocked: usize,
    pub failed: usize,
}

fn wireguard_plan(
    profile: &net_manager_core::daemon_protocol::WireGuardConnectParams,
) -> io::Result<net_manager_core::wireguard_config::WireGuardPlan> {
    let mut plan =
        parse_wireguard_config(&profile.config, &profile.routes).map_err(|_| invalid_data())?;
    net_manager_core::models::validate_secondary(
        profile.role,
        &profile.routes,
        &profile.dns_domains,
    )
    .map_err(|_| invalid_data())?;
    plan.interface_name = profile.interface_name.clone();
    if profile.role == net_manager_core::models::TunnelRole::Secondary {
        if plan.full_ipv4 || plan.full_ipv6 {
            return Err(invalid_data());
        }
        plan.dns_domains = if plan.dns_servers.is_empty() {
            Vec::new()
        } else {
            profile.dns_domains.clone()
        };
    }
    Ok(plan)
}

pub fn validate_definition(uid: u32, definition: &AlwaysOnDefinition) -> io::Result<()> {
    let owner = definition.owner();
    validate_owner(&owner).map_err(|_| invalid_data())?;
    match definition {
        AlwaysOnDefinition::WireGuard(profile) => {
            wireguard_plan(profile)?;
        }
        AlwaysOnDefinition::StaticRoutes(profile) => {
            if owner.starts_with("wg:")
                || owner.starts_with("ovpn:")
                || owner.starts_with("ovpn-probe:")
                || owner.starts_with("xray:")
                || owner.starts_with("mihomo:")
            {
                return Err(invalid_data());
            }
            validate_iface_name(&profile.interface_name).map_err(|_| invalid_data())?;
            if profile.routes.is_empty() {
                return Err(invalid_data());
            }
            let routes: Vec<_> = profile
                .routes
                .iter()
                .map(|route| AppliedRoute {
                    destination: route.destination,
                    interface_index: 1,
                    metric: route.metric,
                    gateway: route.via,
                    table: None,
                })
                .collect();
            validate_apply(&routes).map_err(|_| invalid_data())?;
        }
        AlwaysOnDefinition::XrayTun(profile) => {
            if profile.macos_data_root.is_some() {
                return Err(invalid_data());
            }
            net_manager_core::models::validate_secondary(
                profile.role,
                &profile.routes,
                &profile.dns_domains,
            )
            .map_err(|_| invalid_data())?;
            crate::xray::prepare_xray(uid, (**profile).clone(), 1).map_err(|_| invalid_data())?;
        }
        AlwaysOnDefinition::MihomoTun(profile) => {
            crate::mihomo::prepare_mihomo(uid, profile.clone(), 1).map_err(|_| invalid_data())?;
        }
    }
    Ok(())
}

pub fn apply_definition(
    core: &mut DaemonCore,
    uid: u32,
    definition: &AlwaysOnDefinition,
) -> io::Result<bool> {
    validate_definition(uid, definition)?;
    let owner = definition.owner();
    if let Some(existing) = core
        .owned(uid)
        .into_iter()
        .find(|entry| entry.owner == owner)
    {
        return if existing.state == net_manager_core::daemon_protocol::OwnedState::Applied {
            Ok(false)
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "existing owner needs recovery before replay",
            ))
        };
    }
    match definition {
        AlwaysOnDefinition::WireGuard(profile) => {
            let plan = wireguard_plan(profile)?;
            core.connect_wireguard(uid, &profile.profile_id, plan)?;
        }
        AlwaysOnDefinition::StaticRoutes(profile) => {
            let name = CString::new(profile.interface_name.as_str()).map_err(|_| invalid_data())?;
            // SAFETY: if_nametoindex reads the live link index and does not mutate the network.
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "interface is unavailable",
                ));
            }
            let routes = profile
                .routes
                .iter()
                .map(|route| AppliedRoute {
                    destination: route.destination,
                    interface_index: index,
                    metric: route.metric,
                    gateway: route.via,
                    table: None,
                })
                .collect();
            core.apply_routes(uid, &profile.profile_id, routes)?;
        }
        AlwaysOnDefinition::XrayTun(profile) => {
            core.connect_xray(uid, (**profile).clone())?;
        }
        AlwaysOnDefinition::MihomoTun(profile) => {
            core.connect_mihomo(uid, profile.clone())?;
        }
    }
    Ok(true)
}

pub fn replay(core: &mut DaemonCore, store: &AlwaysOnStore) -> io::Result<ReplayReport> {
    let mut report = ReplayReport::default();
    for (uid, document) in store.load_all()? {
        // One unreadable per-uid store must not block the other users.
        let Ok(document) = document else {
            eprintln!("network-orchestrator-daemon: always-on store of uid {uid} is unreadable");
            report.failed += 1;
            continue;
        };
        if document.paused {
            continue;
        }
        for entry in document.entries.into_iter().filter(|entry| entry.enabled) {
            if let Some(existing) = core
                .owned(uid)
                .into_iter()
                .find(|owner| owner.owner == entry.definition.owner())
            {
                if existing.state == net_manager_core::daemon_protocol::OwnedState::Applied {
                    report.already_active += 1;
                } else {
                    report.blocked += 1;
                }
                continue;
            }
            let result = store
                .restore_definition(uid, entry)
                .and_then(|definition| apply_definition(core, uid, &definition));
            match result {
                Ok(true) => report.started += 1,
                Ok(false) => report.already_active += 1,
                Err(_) => report.failed += 1,
            }
        }
    }
    Ok(report)
}

/// Owners that `replay` installs again: enabled entries of unpaused stores.
pub fn replayable_owners(store: &AlwaysOnStore) -> io::Result<HashSet<(u32, String)>> {
    let mut owners = HashSet::new();
    for (uid, document) in store.load_all()? {
        let Ok(document) = document else {
            continue;
        };
        if document.paused {
            continue;
        }
        for entry in document.entries.iter().filter(|entry| entry.enabled) {
            owners.insert((uid, entry.definition.owner()));
        }
    }
    Ok(owners)
}

impl AlwaysOnStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn uid_dir(&self, uid: u32) -> PathBuf {
        self.root.join(uid.to_string())
    }

    fn path(&self, uid: u32) -> PathBuf {
        self.uid_dir(uid).join(FILE)
    }

    pub fn load_uid(&self, uid: u32) -> io::Result<AlwaysOnDocument> {
        if !check_private_dir(&self.root, false)? || !check_private_dir(&self.uid_dir(uid), false)?
        {
            return Ok(AlwaysOnDocument::default());
        }
        let path = self.path(uid);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(AlwaysOnDocument::default());
            }
            Err(err) => return Err(err),
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != current_uid()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.len() > MAX_DOCUMENT_BYTES as u64
        {
            return Err(invalid_data());
        }
        let bytes = fs::read(path)?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(invalid_data());
        }
        let document: AlwaysOnDocument =
            serde_json::from_slice(&bytes).map_err(|_| invalid_data())?;
        if !matches!(document.version, LEGACY_VERSION | VERSION_WITH_GEO)
            || document.entries.len() > MAX_ENTRIES
        {
            return Err(invalid_data());
        }
        let mut used_slots = [false; MAX_ENTRIES];
        let mut geo_bytes = 0;
        for entry in &document.entries {
            if let Some(files) = entry.geo_files {
                if document.version == LEGACY_VERSION
                    || !matches!(&entry.definition, AlwaysOnDefinition::XrayTun(p) if p.geo_assets.is_none())
                    || files.sizes == [0, 0]
                    || files.sizes.iter().any(|&size| size > MAX_GEO_ASSET_BYTES)
                {
                    return Err(invalid_data());
                }
                let used = used_slots.get_mut(files.slot).ok_or_else(invalid_data)?;
                if std::mem::replace(used, true) {
                    return Err(invalid_data());
                }
                geo_bytes += files.sizes.iter().sum::<u64>();
            }
        }
        if geo_bytes > MAX_GEO_BYTES_PER_UID {
            return Err(invalid_data());
        }
        Ok(document)
    }

    /// Every uid store, each loaded independently so one broken store does
    /// not hide the others. Entries that are not uid directories are ignored.
    pub fn load_all(&self) -> io::Result<Vec<(u32, io::Result<AlwaysOnDocument>)>> {
        if !check_private_dir(&self.root, false)? {
            return Ok(Vec::new());
        }
        let mut uids = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if let Some(uid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            {
                uids.push(uid);
            }
        }
        uids.sort_unstable();
        Ok(uids
            .into_iter()
            .map(|uid| (uid, self.load_uid(uid)))
            .collect())
    }

    pub fn insert(&self, uid: u32, mut definition: AlwaysOnDefinition) -> io::Result<bool> {
        let mut document = self.load_uid(uid)?;
        let owner = definition.owner();
        let pending = if let Some(entry) = document
            .entries
            .iter_mut()
            .find(|entry| entry.definition.owner() == owner)
        {
            let same = if entry.geo_files.is_some() {
                self.restore_definition(uid, entry.clone())? == definition
            } else {
                entry.definition == definition
            };
            if !same {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "definition differs",
                ));
            }
            if entry.enabled {
                return Ok(false);
            }
            entry.enabled = true;
            None
        } else {
            if document.entries.len() >= MAX_ENTRIES {
                return Err(invalid_data());
            }
            let pending = if let AlwaysOnDefinition::XrayTun(profile) = &mut definition {
                match profile.geo_assets.take() {
                    Some(assets)
                        if assets.geoip_dat_b64.is_some() || assets.geosite_dat_b64.is_some() =>
                    {
                        Some(Self::prepare_geo_files(&document, assets)?)
                    }
                    unchanged => {
                        profile.geo_assets = unchanged;
                        None
                    }
                }
            } else {
                None
            };
            let geo_files = pending.as_ref().map(|pending| pending.files);
            if geo_files.is_some() {
                document.version = VERSION_WITH_GEO;
            }
            document.entries.push(StoredEntry {
                enabled: true,
                definition,
                geo_files,
            });
            pending
        };
        self.save(uid, &document, pending)?;
        Ok(true)
    }

    fn geo_path(&self, uid: u32, slot: usize, name: &str) -> PathBuf {
        self.uid_dir(uid).join(format!("geo-{slot}-{name}.dat"))
    }

    fn remove_geo_files(&self, uid: u32, slot: usize) -> io::Result<()> {
        for name in GEO_FILES {
            match fs::remove_file(self.geo_path(uid, slot, name)) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn prepare_geo_files(
        document: &AlwaysOnDocument,
        assets: XrayGeoAssets,
    ) -> io::Result<PendingGeoFiles> {
        let decode = |asset: Option<String>| asset.as_deref().map(decode_geo_asset).transpose();
        let data = [
            decode(assets.geoip_dat_b64)?,
            decode(assets.geosite_dat_b64)?,
        ];
        let sizes = data
            .each_ref()
            .map(|bytes| bytes.as_ref().map_or(0, |b| b.len() as u64));

        let mut used_slots = [false; MAX_ENTRIES];
        let mut total = sizes.iter().sum::<u64>();
        for files in document.entries.iter().filter_map(|entry| entry.geo_files) {
            used_slots[files.slot] = true;
            total += files.sizes.iter().sum::<u64>();
        }
        if total > MAX_GEO_BYTES_PER_UID {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        let slot = used_slots
            .iter()
            .position(|used| !used)
            .ok_or_else(invalid_data)?;
        Ok(PendingGeoFiles {
            files: GeoFiles { slot, sizes },
            data,
        })
    }

    fn restore_definition(&self, uid: u32, entry: StoredEntry) -> io::Result<AlwaysOnDefinition> {
        let mut definition = entry.definition;
        if let Some(files) = entry.geo_files {
            let AlwaysOnDefinition::XrayTun(profile) = &mut definition else {
                return Err(invalid_data());
            };
            let read = |index: usize| {
                read_geo_file(
                    &self.geo_path(uid, files.slot, GEO_FILES[index]),
                    files.sizes[index],
                )
            };
            profile.geo_assets = Some(XrayGeoAssets {
                geoip_dat_b64: read(0)?,
                geosite_dat_b64: read(1)?,
            });
        }
        Ok(definition)
    }

    pub(crate) fn enabled_definition(
        &self,
        uid: u32,
        owner: &str,
    ) -> io::Result<Option<AlwaysOnDefinition>> {
        let document = self.load_uid(uid)?;
        if document.paused {
            return Ok(None);
        }
        document
            .entries
            .into_iter()
            .find(|entry| entry.enabled && entry.definition.owner() == owner)
            .map(|entry| self.restore_definition(uid, entry))
            .transpose()
    }

    pub fn disable(&self, uid: u32, owner: &str) -> io::Result<bool> {
        let mut document = self.load_uid(uid)?;
        let Some(entry) = document
            .entries
            .iter_mut()
            .find(|entry| entry.definition.owner() == owner)
        else {
            return Ok(false);
        };
        entry.enabled = false;
        self.save(uid, &document, None)?;
        Ok(true)
    }

    pub fn remove(&self, uid: u32, owner: &str) -> io::Result<bool> {
        let mut document = self.load_uid(uid)?;
        let Some(index) = document
            .entries
            .iter()
            .position(|entry| entry.definition.owner() == owner)
        else {
            return Ok(false);
        };
        let removed = document.entries.remove(index);
        self.save(uid, &document, None)?;
        if let Some(files) = removed.geo_files {
            self.remove_geo_files(uid, files.slot)?;
            fs::File::open(self.uid_dir(uid))?.sync_all()?;
        }
        Ok(true)
    }

    pub fn pause(&self, uid: u32) -> io::Result<()> {
        let mut document = self.load_uid(uid)?;
        document.paused = true;
        self.save(uid, &document, None)
    }

    pub fn resume(&self, uid: u32) -> io::Result<()> {
        let mut document = self.load_uid(uid)?;
        document.paused = false;
        self.save(uid, &document, None)
    }

    fn save(
        &self,
        uid: u32,
        document: &AlwaysOnDocument,
        pending: Option<PendingGeoFiles>,
    ) -> io::Result<()> {
        let bytes = serde_json::to_vec(document).map_err(|_| invalid_data())?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        check_private_dir(&self.root, true)?;
        let dir = self.uid_dir(uid);
        check_private_dir(&dir, true)?;
        let directory = fs::File::open(&dir)?;
        if let Some(pending) = pending {
            let slot = pending.files.slot;
            // An interrupted registration may have left files in this unreferenced slot.
            self.remove_geo_files(uid, slot)?;
            for (name, data) in GEO_FILES.into_iter().zip(pending.data) {
                if let Some(data) = data {
                    write_private_file(&self.geo_path(uid, slot, name), &data)?;
                }
            }
            // The metadata must not become durable before its asset files.
            directory.sync_all()?;
        }
        let path = self.path(uid);
        let temp = dir.join("definitions.json.tmp");
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        directory.sync_all()
    }
}

fn read_geo_file(path: &Path, size: u64) -> io::Result<Option<String>> {
    if size == 0 {
        return Ok(None);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != current_uid()
        || metadata.mode() & 0o077 != 0
        || metadata.len() != size
    {
        return Err(invalid_data());
    }
    let mut encoded = base64::write::EncoderWriter::new(
        Vec::with_capacity(4 * (size as usize).div_ceil(3)),
        &STANDARD,
    );
    if io::copy(&mut file.take(size + 1), &mut encoded)? != size {
        return Err(invalid_data());
    }
    Ok(Some(
        String::from_utf8(encoded.finish()?).map_err(|_| invalid_data())?,
    ))
}

pub(crate) fn check_private_dir(path: &Path, create: bool) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound && create => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            fs::symlink_metadata(path)?
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != current_uid()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(invalid_data());
    }
    Ok(true)
}

pub(crate) fn current_uid() -> u32 {
    // SAFETY: geteuid has no failure mode.
    unsafe { libc::geteuid() }
}

pub(crate) fn invalid_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "always-on definitions are not safe to load",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use net_manager_core::daemon_protocol::{AlwaysOnDefinition, WireGuardConnectParams};
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "netorch-always-on-{}-{label}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn wireguard(id: &str) -> AlwaysOnDefinition {
        AlwaysOnDefinition::WireGuard(WireGuardConnectParams {
            profile_id: id.into(),
            config: "PrivateKey = secret-marker".into(),
            routes: Vec::new(),
            interface_name: None,
            role: Default::default(),
            dns_domains: Vec::new(),
        })
    }

    fn secondary_definition(allowed: &str) -> AlwaysOnDefinition {
        use net_manager_core::models::{PolicyRoute, TunnelRole};
        AlwaysOnDefinition::WireGuard(WireGuardConnectParams {
            profile_id: "office".into(),
            config: format!("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.77.0.2/24\nDNS = 10.77.0.1, untrusted.example\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = {allowed}\nEndpoint = 192.0.2.1:51820\n"),
            routes: vec![PolicyRoute { destination: "10.77.0.0/24".parse().unwrap(), metric: 5, via: None }],
            interface_name: Some("office".into()),
            role: TunnelRole::Secondary,
            dns_domains: vec!["office.example".into()],
        })
    }

    #[test]
    fn enrollment_and_replay_reject_secondary_full_capture_and_invalid_scope() {
        let AlwaysOnDefinition::WireGuard(mut full_profile) =
            secondary_definition("0.0.0.0/0, ::/0")
        else {
            unreachable!()
        };
        full_profile.routes = vec![net_manager_core::models::PolicyRoute {
            destination: "0.0.0.0/0".parse().unwrap(),
            metric: 5,
            via: None,
        }];
        let full = AlwaysOnDefinition::WireGuard(full_profile);
        assert!(validate_definition(1000, &full).is_err());
        let dir = test_dir("secondary-full");
        let (mut core, recorder) = fake_core(&dir);
        assert!(apply_definition(&mut core, 1000, &full).is_err());
        assert!(recorder.ops().is_empty());
        let AlwaysOnDefinition::WireGuard(mut invalid) = secondary_definition("10.77.0.0/24")
        else {
            unreachable!()
        };
        invalid.routes.clear();
        assert!(
            validate_definition(1000, &AlwaysOnDefinition::WireGuard(invalid.clone())).is_err()
        );
        invalid.routes.push(net_manager_core::models::PolicyRoute {
            destination: "10.77.0.0/24".parse().unwrap(),
            metric: 5,
            via: None,
        });
        invalid.dns_domains = vec!["bad..domain".into()];
        assert!(validate_definition(1000, &AlwaysOnDefinition::WireGuard(invalid)).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn secondary_replay_scopes_dns_to_explicit_profile_domains() {
        let AlwaysOnDefinition::WireGuard(profile) = secondary_definition("10.77.0.0/24") else {
            unreachable!()
        };
        let plan = wireguard_plan(&profile).unwrap();
        assert_eq!(plan.dns_domains, ["office.example"]);
        assert_eq!(plan.interface_name.as_deref(), Some("office"));
        assert!(!plan.full_ipv4 && !plan.full_ipv6);
        assert!(validate_definition(1000, &AlwaysOnDefinition::WireGuard(profile)).is_ok());
    }

    #[test]
    fn private_per_uid_store_preserves_definitions_and_pause() {
        use std::os::unix::fs::PermissionsExt;

        let dir = test_dir("roundtrip");
        let store = AlwaysOnStore::new(dir.join("profiles"));
        assert!(store.insert(1000, wireguard("home")).unwrap());
        assert!(!store.insert(1000, wireguard("home")).unwrap());
        store.pause(1000).unwrap();

        let reopened = AlwaysOnStore::new(dir.join("profiles"));
        assert!(reopened.load_uid(1000).unwrap().paused);
        assert_eq!(reopened.load_uid(1000).unwrap().entries.len(), 1);
        assert!(reopened.load_uid(1001).unwrap().entries.is_empty());
        assert_eq!(
            fs::metadata(dir.join("profiles/1000/definitions.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir.join("profiles/1000"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        reopened.resume(1000).unwrap();
        assert!(!reopened.load_uid(1000).unwrap().paused);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disable_tombstone_survives_restart_and_remove_clears_it() {
        let dir = test_dir("disable");
        let store = AlwaysOnStore::new(dir.join("profiles"));
        store.insert(1000, wireguard("home")).unwrap();
        assert!(store.disable(1000, "wg:home").unwrap());
        let reopened = AlwaysOnStore::new(dir.join("profiles"));
        assert!(!reopened.load_uid(1000).unwrap().entries[0].enabled);
        assert!(reopened.remove(1000, "wg:home").unwrap());
        assert!(reopened.load_uid(1000).unwrap().entries.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    fn xray_geo(id: &str, geoip: Option<&[u8]>, geosite: Option<&[u8]>) -> AlwaysOnDefinition {
        use base64::Engine;
        serde_json::from_value(serde_json::json!({
            "kind": "xrayTun",
            "profile": {
                "profileId": id,
                "config": "{}",
                "geoAssets": {
                    "geoipDatB64": geoip.map(|bytes| STANDARD.encode(bytes)),
                    "geositeDatB64": geosite.map(|bytes| STANDARD.encode(bytes)),
                },
            }
        }))
        .unwrap()
    }

    #[test]
    fn always_on_large_geo_snapshot_survives_reopen_and_removal() {
        let dir = test_dir("large-geo");
        let store = AlwaysOnStore::new(dir.join("profiles"));
        let large = vec![0x4a; 7 * 1024 * 1024];
        let definition = xray_geo("office", Some(&large), Some(b"site"));
        assert!(store.insert(1000, definition.clone()).unwrap());
        assert!(fs::metadata(store.path(1000)).unwrap().len() < 1024);

        let reopened = AlwaysOnStore::new(dir.join("profiles"));
        assert_eq!(
            reopened.enabled_definition(1000, "xray:office").unwrap(),
            Some(definition.clone())
        );
        assert!(!reopened.insert(1000, definition).unwrap());
        assert!(reopened.remove(1000, "xray:office").unwrap());
        assert_eq!(fs::read_dir(reopened.uid_dir(1000)).unwrap().count(), 1);
        assert!(reopened
            .insert(1000, xray_geo("next", None, Some(b"other")))
            .unwrap());
        assert_eq!(
            reopened.enabled_definition(1000, "xray:next").unwrap(),
            Some(xray_geo("next", None, Some(b"other")))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn always_on_unreadable_geo_does_not_block_another_enrollment() {
        use std::os::unix::fs::symlink;

        let dir = test_dir("missing-geo");
        let store = AlwaysOnStore::new(dir.join("profiles"));
        store
            .insert(1000, xray_geo("office", Some(b"ip"), None))
            .unwrap();
        store.insert(1000, static_routes("local")).unwrap();
        let entry = &store.load_uid(1000).unwrap().entries[0];
        let path = store.geo_path(1000, entry.geo_files.unwrap().slot, GEO_FILES[0]);
        fs::remove_file(&path).unwrap();
        let target = dir.join("outside");
        write_private_file(&target, b"ip").unwrap();
        symlink(&target, &path).unwrap();

        let (mut core, _) = fake_core(&dir);
        let report = replay(&mut core, &store).unwrap();
        assert_eq!((report.started, report.failed), (1, 1));
        assert_eq!(core.owned(1000)[0].owner, "local");
        assert!(store.remove(1000, "xray:office").unwrap());
        assert_eq!(fs::read(target).unwrap(), b"ip");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn always_on_legacy_inline_geo_is_still_loaded() {
        let dir = test_dir("legacy-geo");
        let store = AlwaysOnStore::new(dir.join("profiles"));
        let definition = xray_geo("legacy", Some(b"ip"), None);
        store
            .save(
                1000,
                &AlwaysOnDocument {
                    version: LEGACY_VERSION,
                    paused: false,
                    entries: vec![StoredEntry {
                        enabled: true,
                        definition: definition.clone(),
                        geo_files: None,
                    }],
                },
                None,
            )
            .unwrap();
        assert_eq!(
            store.enabled_definition(1000, "xray:legacy").unwrap(),
            Some(definition)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn symlinked_uid_directory_is_rejected_without_touching_target() {
        use std::os::unix::fs::symlink;

        let dir = test_dir("symlink");
        let target = dir.join("outside");
        fs::create_dir(&target).unwrap();
        let root = dir.join("profiles");
        fs::create_dir(&root).unwrap();
        symlink(&target, root.join("1000")).unwrap();
        let store = AlwaysOnStore::new(root);
        assert!(store.insert(1000, wireguard("home")).is_err());
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn static_definitions_cannot_use_tunnel_owner_prefixes() {
        use net_manager_core::daemon_protocol::AlwaysOnStaticRoutes;
        use net_manager_core::models::PolicyRoute;

        for owner in [
            "wg:home",
            "ovpn:home",
            "ovpn-probe:home",
            "xray:home",
            "mihomo:home",
        ] {
            let definition = AlwaysOnDefinition::StaticRoutes(AlwaysOnStaticRoutes {
                profile_id: owner.into(),
                interface_name: "eth0".into(),
                routes: vec![PolicyRoute {
                    destination: "10.1.0.0/16".parse().unwrap(),
                    metric: 5,
                    via: None,
                }],
            });
            assert!(validate_definition(1000, &definition).is_err(), "{owner}");
        }
    }

    #[test]
    fn missing_owned_static_route_is_reconciled_without_touching_foreign_route() {
        use crate::core::testing::{FakeLinks, FakeRoutes, Op, Recorder};
        use crate::core::DaemonCore;
        use net_manager_core::journal::{JournalStore, JOURNAL_FILE};
        use net_manager_core::models::AppliedRoute;

        let dir = test_dir("flap");
        let recorder = Recorder::default();
        let mut core = DaemonCore::open(
            JournalStore::new(dir.join(JOURNAL_FILE)),
            Box::new(FakeRoutes::new(&recorder)),
            Box::new(FakeLinks(recorder.clone())),
        )
        .unwrap();
        let owned = AppliedRoute::on_link("198.18.88.0/24".parse().unwrap(), 2, 5);
        core.apply_routes(1000, "office", vec![owned.clone()])
            .unwrap();
        let replayable = HashSet::from([(1000, "office".to_string())]);
        assert_eq!(
            core.reconcile_static_routes(std::slice::from_ref(&owned), &replayable)
                .unwrap(),
            0
        );
        let foreign = AppliedRoute::on_link("198.18.88.0/24".parse().unwrap(), 2, 99);
        assert_eq!(
            core.reconcile_static_routes(&[foreign], &replayable)
                .unwrap(),
            1
        );
        assert!(core.owned(1000).is_empty());
        assert_eq!(
            recorder.ops().last(),
            Some(&Op::Remove(owned.destination.to_string()))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    fn fake_core(dir: &Path) -> (DaemonCore, crate::core::testing::Recorder) {
        use crate::core::testing::{FakeLinks, FakeRoutes, Recorder};
        use net_manager_core::journal::{JournalStore, JOURNAL_FILE};

        let recorder = Recorder::default();
        let core = DaemonCore::open(
            JournalStore::new(dir.join(JOURNAL_FILE)),
            Box::new(FakeRoutes::new(&recorder)),
            Box::new(FakeLinks(recorder.clone())),
        )
        .unwrap();
        (core, recorder)
    }

    fn static_routes(id: &str) -> AlwaysOnDefinition {
        use net_manager_core::daemon_protocol::AlwaysOnStaticRoutes;
        use net_manager_core::models::PolicyRoute;

        AlwaysOnDefinition::StaticRoutes(AlwaysOnStaticRoutes {
            profile_id: id.into(),
            interface_name: "lo".into(),
            routes: vec![PolicyRoute {
                destination: "198.18.77.0/24".parse().unwrap(),
                metric: 5,
                via: None,
            }],
        })
    }

    #[test]
    fn broken_uid_store_is_skipped_without_failing_replay() {
        let dir = test_dir("broken-uid");
        let store = AlwaysOnStore::new(dir.join("profiles"));
        store.insert(1000, static_routes("office")).unwrap();
        fs::write(dir.join("profiles/1000/definitions.json"), "{broken").unwrap();
        store.insert(1001, static_routes("office")).unwrap();
        let (mut core, _recorder) = fake_core(&dir);
        let report = replay(&mut core, &store).unwrap();
        assert_eq!((report.started, report.failed), (1, 1));
        assert_eq!(core.owned(1001).len(), 1);
        assert_eq!(
            replayable_owners(&store).unwrap(),
            HashSet::from([(1001, "office".to_string())])
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reconcile_normalizes_ipv6_metric_and_skips_non_always_on_owners() {
        use net_manager_core::models::AppliedRoute;

        let dir = test_dir("reconcile-scope");
        let (mut core, recorder) = fake_core(&dir);
        let v6 = AppliedRoute::on_link("fd00:77::/64".parse().unwrap(), 2, 0);
        core.apply_routes(1000, "office", vec![v6.clone()]).unwrap();
        let ui_owned = AppliedRoute::on_link("198.18.66.0/24".parse().unwrap(), 2, 5);
        core.apply_routes(1000, "ui", vec![ui_owned]).unwrap();
        let replayable = HashSet::from([(1000, "office".to_string())]);
        let kernel_v6 = AppliedRoute { metric: 1024, ..v6 };
        assert_eq!(
            core.reconcile_static_routes(&[kernel_v6], &replayable)
                .unwrap(),
            0
        );
        assert_eq!(core.owned(1000).len(), 2);
        assert_eq!(recorder.ops().len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
