//! What this computer has and how busy it is right now: operating system, processor, memory,
//! graphics and the disk where downloads go. Read locally, on request; nothing here is sent
//! anywhere.

use serde::Serialize;
use std::path::Path;
use std::sync::OnceLock;
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

#[derive(Debug, Clone, Default, Serialize)]
pub struct HostSpecs {
    pub os: String,
    pub cpu: String,
    pub cpu_cores: usize,
    pub cpu_threads: usize,
    /// Share of the processor in use, measured over a fifth of a second.
    pub cpu_load_percent: f32,
    pub ram_total_gb: f64,
    pub ram_available_gb: f64,
    pub gpus: Vec<Gpu>,
    /// Graphics and processor share the RAM (Apple silicon).
    pub unified_memory: bool,
    /// The disk that holds the folder given to `read`.
    pub disk_free_gb: Option<f64>,
    pub disk_total_gb: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Gpu {
    pub name: String,
    /// Its own memory; None when unknown or shared with the processor.
    pub vram_gb: Option<f64>,
}

/// Graphics memory below this is a processor's built-in graphics, too small to run a model in.
const DEDICATED_GPU_GB: f64 = 2.0;

impl HostSpecs {
    /// Memory a language model can run in quickly: a graphics card's own memory, or most of the
    /// RAM when graphics share it. Zero when the model would run on the processor alone.
    pub fn fast_memory_gb(&self) -> f64 {
        if self.unified_memory {
            return self.ram_total_gb * 0.6;
        }
        self.gpus
            .iter()
            .filter_map(|gpu| gpu.vram_gb)
            .filter(|gb| *gb >= DEDICATED_GPU_GB)
            .fold(0.0, f64::max)
    }
}

/// Reads this computer's specs. `storage` is a folder on the disk that counts (where downloads
/// go); it need not exist yet. Takes about a fifth of a second, to measure the processor load.
pub fn read(storage: &Path) -> HostSpecs {
    let kind = RefreshKind::nothing()
        .with_cpu(CpuRefreshKind::nothing().with_cpu_usage())
        .with_memory(MemoryRefreshKind::nothing().with_ram());
    let mut sys = System::new_with_specifics(kind);
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    sys.refresh_cpu_usage();
    let threads = sys.cpus().len();
    let first = sys.cpus().first();
    let brand = first.map(|cpu| cpu.brand().trim().to_string());
    let os = System::long_os_version().or_else(System::name);
    let space = disk_space(storage);
    HostSpecs {
        os: os.unwrap_or_else(|| std::env::consts::OS.to_string()),
        cpu: brand
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "unknown processor".to_string()),
        cpu_cores: sys.physical_core_count().unwrap_or(threads),
        cpu_threads: threads,
        cpu_load_percent: sys.global_cpu_usage(),
        ram_total_gb: sys.total_memory() as f64 / GB,
        ram_available_gb: sys.available_memory() as f64 / GB,
        gpus: gpus(),
        unified_memory: cfg!(all(target_os = "macos", target_arch = "aarch64")),
        disk_free_gb: space.map(|(free, _)| free as f64 / GB),
        disk_total_gb: space.map(|(_, total)| total as f64 / GB),
    }
}

/// The graphics adapters, read once: they do not change while the app runs.
fn gpus() -> Vec<Gpu> {
    static GPUS: OnceLock<Vec<Gpu>> = OnceLock::new();
    GPUS.get_or_init(read_gpus).clone()
}

/// Free and total bytes of the disk holding `path`, or its nearest existing parent.
fn disk_space(path: &Path) -> Option<(u64, u64)> {
    let existing = path.ancestors().find(|p| p.exists())?;
    space_of(existing)
}

#[cfg(windows)]
fn space_of(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut free, mut total) = (0u64, 0u64);
    let none = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated, the two out pointers are valid, the last may be null.
    let done = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, none) };
    (done != 0).then_some((free, total))
}

#[cfg(unix)]
fn space_of(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: an all-zero statvfs is a valid value to be filled in.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is NUL-terminated and `stat` is a valid out pointer.
    if unsafe { libc::statvfs(name.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let block = stat.f_frsize as u64;
    Some((stat.f_bavail as u64 * block, stat.f_blocks as u64 * block))
}

/// The display adapters Windows installed drivers for (`DriverDesc`), with their own memory.
#[cfg(windows)]
fn read_gpus() -> Vec<Gpu> {
    const CLASS: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let mut found = Vec::new();
    for index in 0..16 {
        let key = format!(r"{CLASS}\{index:04}");
        let Ok(values) = crate::platform::read_registry_values(true, &key) else {
            continue;
        };
        let Some(name) = data_of(&values.values, "DriverDesc") else {
            continue;
        };
        let name = crate::platform::registry_text(&name);
        // The basic and remote display drivers are not graphics cards.
        if name.trim().is_empty() || name.starts_with("Microsoft ") {
            continue;
        }
        let memory = data_of(&values.values, "HardwareInformation.qwMemorySize")
            .or_else(|| data_of(&values.values, "HardwareInformation.MemorySize"))
            .and_then(|data| little_endian(&data));
        let vram_gb = memory.map(|bytes| bytes as f64 / GB);
        found.push(Gpu {
            name: name.trim().to_string(),
            vram_gb: vram_gb.filter(|gb| *gb >= 0.01),
        });
    }
    found
}

/// The data of the registry value called `name`, in any case.
#[cfg(windows)]
fn data_of(values: &[crate::platform::RegistryValue], name: &str) -> Option<Vec<u8>> {
    let value = values.iter().find(|v| v.name.eq_ignore_ascii_case(name))?;
    value.data.clone()
}

/// A REG_QWORD or REG_DWORD (or a 4- or 8-byte REG_BINARY) as a number.
#[cfg(any(windows, test))]
fn little_endian(data: &[u8]) -> Option<u64> {
    match data.len() {
        8 => Some(u64::from_le_bytes(data.try_into().ok()?)),
        4 => Some(u64::from(u32::from_le_bytes(data.try_into().ok()?))),
        _ => None,
    }
}

/// The graphics `system_profiler` reports. Apple silicon reports no memory of its own.
#[cfg(target_os = "macos")]
fn read_gpus() -> Vec<Gpu> {
    let output = std::process::Command::new("/usr/sbin/system_profiler")
        .args(["SPDisplaysDataType", "-json"])
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return Vec::new();
    };
    let Some(list) = json["SPDisplaysDataType"].as_array() else {
        return Vec::new();
    };
    list.iter().filter_map(mac_gpu).collect()
}

#[cfg(any(target_os = "macos", test))]
fn mac_gpu(item: &serde_json::Value) -> Option<Gpu> {
    let name = item["sppci_model"].as_str()?.trim().to_string();
    let vram = ["spdisplays_vram", "spdisplays_vram_shared"]
        .iter()
        .find_map(|key| item[*key].as_str())
        .and_then(size_gb);
    Some(Gpu {
        name,
        vram_gb: vram,
    })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn read_gpus() -> Vec<Gpu> {
    Vec::new()
}

/// "1536 MB" or "8 GB" in GB.
#[cfg(any(target_os = "macos", test))]
fn size_gb(text: &str) -> Option<f64> {
    let mut words = text.split_whitespace();
    let number: f64 = words.next()?.parse().ok()?;
    match words.next()?.to_ascii_uppercase().as_str() {
        "GB" => Some(number),
        "MB" => Some(number / 1024.0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_computer_is_read() {
        let specs = read(&std::env::temp_dir().join("thenex-host-test-not-made"));
        assert!(specs.cpu_threads >= 1 && specs.cpu_cores >= 1);
        assert!(specs.ram_total_gb > 0.1);
        assert!(specs.ram_available_gb <= specs.ram_total_gb);
        assert!((0.0..=100.0).contains(&specs.cpu_load_percent));
        assert!(!specs.os.is_empty() && !specs.cpu.is_empty());
        let free = specs.disk_free_gb.unwrap();
        assert!(free > 0.0 && free <= specs.disk_total_gb.unwrap());
    }

    #[test]
    fn graphics_memory_counts_only_when_a_model_can_use_it() {
        let gpu = |name: &str, vram_gb| Gpu {
            name: name.into(),
            vram_gb,
        };
        let mut specs = HostSpecs {
            ram_total_gb: 16.0,
            gpus: vec![gpu("Intel UHD", Some(0.13)), gpu("RTX 4060", Some(8.0))],
            ..HostSpecs::default()
        };
        assert_eq!(specs.fast_memory_gb(), 8.0);
        specs.gpus.pop();
        // Built-in graphics are too small.
        assert_eq!(specs.fast_memory_gb(), 0.0);
        specs.unified_memory = true;
        assert!((specs.fast_memory_gb() - 9.6).abs() < 1e-9);
    }

    #[test]
    fn sizes_and_registry_numbers_are_read() {
        assert_eq!(size_gb("1536 MB"), Some(1.5));
        assert_eq!(size_gb("8 GB"), Some(8.0));
        assert_eq!(size_gb("lots"), None);
        assert_eq!(little_endian(&8u64.to_le_bytes()), Some(8));
        assert_eq!(little_endian(&7u32.to_le_bytes()), Some(7));
        assert_eq!(little_endian(&[1, 2, 3]), None);
        let item = serde_json::json!({"sppci_model": "Apple M2", "sppci_cores": "10"});
        assert_eq!(mac_gpu(&item).unwrap().vram_gb, None);
        let item = serde_json::json!({"sppci_model": " Radeon Pro ", "spdisplays_vram": "4 GB"});
        let gpu = mac_gpu(&item).unwrap();
        assert_eq!((gpu.name.as_str(), gpu.vram_gb), ("Radeon Pro", Some(4.0)));
    }
}
