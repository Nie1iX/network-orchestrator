use reqwest::header::{HeaderMap, HeaderValue};

pub(super) async fn headers() -> &'static HeaderMap {
    static HEADERS: tokio::sync::OnceCell<HeaderMap> = tokio::sync::OnceCell::const_new();
    HEADERS
        .get_or_init(|| async {
            let os = match std::env::consts::OS {
                "linux" => "Linux",
                "macos" => "macOS",
                "windows" => "Windows",
                other => other,
            };
            let (version, model) = platform_details().await;
            build_headers(os, version.as_deref(), model.as_deref())
        })
        .await
}

fn build_headers(os: &'static str, version: Option<&str>, model: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-device-os", HeaderValue::from_static(os));
    for (name, value) in [("x-ver-os", version), ("x-device-model", model)] {
        if let Some(value) = value {
            let value = value.trim_matches(|c: char| c == '\0' || c.is_whitespace());
            if !value.is_empty() && value.len() <= 128 {
                if let Ok(value) = HeaderValue::from_str(value) {
                    headers.insert(name, value);
                }
            }
        }
    }
    headers
}

#[cfg(target_os = "linux")]
async fn platform_details() -> (Option<String>, Option<String>) {
    let version = tokio::fs::read_to_string("/etc/os-release")
        .await
        .ok()
        .and_then(|release| {
            release
                .lines()
                .find_map(|line| line.strip_prefix("VERSION_ID="))
                .map(|value| value.trim_matches(['\'', '"']))
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        });
    let version = match version {
        Some(_) => version,
        None => tokio::fs::read_to_string("/proc/sys/kernel/osrelease")
            .await
            .ok(),
    };
    let model = match tokio::fs::read_to_string("/sys/class/dmi/id/product_name").await {
        Ok(model) => Some(model),
        Err(_) => tokio::fs::read_to_string("/sys/firmware/devicetree/base/model")
            .await
            .ok(),
    };
    (version, model)
}

#[cfg(target_os = "macos")]
async fn platform_details() -> (Option<String>, Option<String>) {
    async fn output(program: &str, args: &[&str]) -> Option<String> {
        let result = tokio::process::Command::new(program)
            .args(args)
            .kill_on_drop(true)
            .output()
            .await
            .ok()?;
        if !result.status.success() {
            return None;
        }
        String::from_utf8(result.stdout).ok()
    }
    tokio::join!(
        output("/usr/bin/sw_vers", &["-productVersion"]),
        output("/usr/sbin/sysctl", &["-n", "hw.model"])
    )
}

#[cfg(target_os = "windows")]
async fn platform_details() -> (Option<String>, Option<String>) {
    use windows::core::{w, PCWSTR};
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    fn registry_string(key: PCWSTR, value: PCWSTR) -> Option<String> {
        let mut buffer = [0u16; 256];
        let mut size = std::mem::size_of_val(&buffer) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key,
                value,
                RRF_RT_REG_SZ,
                None,
                Some(buffer.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        status
            .is_ok()
            .then(|| String::from_utf16_lossy(&buffer[..size as usize / 2]))
    }
    (
        registry_string(
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            w!("CurrentBuildNumber"),
        ),
        registry_string(
            w!("HARDWARE\\DESCRIPTION\\System\\BIOS"),
            w!("SystemProductName"),
        ),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
async fn platform_details() -> (Option<String>, Option<String>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_device_headers_trim_values_and_omit_unavailable_or_unsafe_values() {
        let headers = build_headers("Linux", Some(" 24.04\n"), Some("Test Model\0"));
        assert_eq!(headers["x-device-os"], "Linux");
        assert_eq!(headers["x-ver-os"], "24.04");
        assert_eq!(headers["x-device-model"], "Test Model");

        let headers = build_headers("Linux", None, Some("Bad\r\nInjected: value"));
        assert!(!headers.contains_key("x-ver-os"));
        assert!(!headers.contains_key("x-device-model"));
    }
}
