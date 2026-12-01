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
    /// Every fixed drive (Windows), or the start-up disk (macOS).
    pub drives: Vec<Drive>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Drive {
    pub name: String,
    pub free_gb: f64,
    pub total_gb: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Gpu {
    pub name: String,
    /// Its own memory; None when unknown or shared with the processor.
    pub vram_gb: Option<f64>,
}

/// A program installed on this computer, as it names itself.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Program {
    pub name: String,
    /// Who made it, when it says; empty when it does not.
    pub publisher: String,
}

/// Graphics memory below this is a processor's built-in graphics, too small to run a model in.
const DEDICATED_GPU_GB: f64 = 2.0;

/// At most this many installed programs are listed.
const MAX_PROGRAMS: usize = 2000;

/// A program's name or maker is cut to this many characters.
const MAX_PROGRAM_TEXT: usize = 100;

/// At most this many open apps are listed.
const MAX_OPEN_APPS: usize = 200;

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
        drives: read_drives(),
    }
}

/// A drive and its space, if it can be read.
fn drive(name: String) -> Option<Drive> {
    let (free, total) = space_of(Path::new(&name))?;
    Some(Drive {
        name,
        free_gb: free as f64 / GB,
        total_gb: total as f64 / GB,
    })
}

/// The fixed drives: no removable, network or optical ones.
#[cfg(windows)]
fn read_drives() -> Vec<Drive> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;
    // SAFETY: takes no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut found = Vec::new();
    for (bit, letter) in ('A'..='Z').enumerate() {
        if mask & (1u32 << bit) == 0 {
            continue;
        }
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated.
        if unsafe { GetDriveTypeW(wide.as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        found.extend(drive(root));
    }
    found
}

#[cfg(not(windows))]
fn read_drives() -> Vec<Drive> {
    drive("/".to_string()).into_iter().collect()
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
        let integrated = is_integrated(&name);
        let memory = data_of(&values.values, "HardwareInformation.qwMemorySize")
            .or_else(|| data_of(&values.values, "HardwareInformation.MemorySize"))
            .and_then(|data| little_endian(&data));
        let vram_gb = memory.map(|bytes| bytes as f64 / GB);
        found.push(Gpu {
            name: name.trim().to_string(),
            vram_gb: vram_gb.filter(|gb| *gb >= 0.01 && !integrated),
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

/// Graphics built into the processor share the RAM, but Windows reports the slice set aside for
/// them as their memory (2 GB on many AMD laptops), which a model cannot use as its own. Only
/// known graphics-card families count as having memory of their own.
#[cfg(any(windows, test))]
fn is_integrated(name: &str) -> bool {
    const CARDS: &[&str] = &[
        "nvidia",
        "geforce",
        "quadro",
        "radeon rx",
        "radeon pro",
        "arc(tm) a",
        "arc(tm) b",
        "arc a",
        "arc b",
    ];
    let name = name.to_ascii_lowercase();
    !CARDS.iter().any(|card| name.contains(card))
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

/// The programs installed on this computer, sorted by name: Windows' list of installed programs
/// (for everyone and for this person), or the apps in the Applications folders on macOS. Names
/// are as the programs give them. Read on request, read-only, never sent anywhere.
pub fn installed_programs() -> Vec<Program> {
    let mut found = read_programs();
    found.retain(|p| !p.name.is_empty());
    found.sort_by_key(|p| p.name.to_lowercase());
    found.dedup_by(|later, kept| later.name.to_lowercase() == kept.name.to_lowercase());
    found.truncate(MAX_PROGRAMS);
    found
}

/// Text as listed: no control characters, at most `MAX_PROGRAM_TEXT` characters.
#[cfg(any(windows, target_os = "macos", test))]
fn tidy(text: &str) -> String {
    let kept: String = text.chars().filter(|c| !c.is_control()).collect();
    kept.trim().chars().take(MAX_PROGRAM_TEXT).collect()
}

/// The entries of "Installed apps": 64-bit and 32-bit programs for everyone, and this person's.
#[cfg(windows)]
fn read_programs() -> Vec<Program> {
    const LIST: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const LIST_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
    let mut found = Vec::new();
    for (local_machine, list) in [(true, LIST), (true, LIST_32), (false, LIST)] {
        let Ok(keys) = crate::platform::read_registry_subkeys(local_machine, list) else {
            continue;
        };
        for key in keys {
            let entry = format!(r"{list}\{key}");
            let Ok(values) = crate::platform::read_registry_values(local_machine, &entry) else {
                continue;
            };
            found.extend(program_of(&values.values));
        }
    }
    found
}

/// A program from its entry; None for parts of Windows and for updates, which "Installed apps"
/// does not show either.
#[cfg(windows)]
fn program_of(values: &[crate::platform::RegistryValue]) -> Option<Program> {
    let text = |name: &str| data_of(values, name).map(|data| crate::platform::registry_text(&data));
    let hidden = data_of(values, "SystemComponent").and_then(|data| little_endian(&data));
    let update = text("ParentKeyName").is_some();
    if hidden == Some(1) || update {
        return None;
    }
    let name = tidy(&text("DisplayName")?);
    let publisher = text("Publisher").map(|p| tidy(&p)).unwrap_or_default();
    Some(Program { name, publisher })
}

/// The apps in /Applications and in this person's Applications folder.
#[cfg(target_os = "macos")]
fn read_programs() -> Vec<Program> {
    let mut places = vec![std::path::PathBuf::from("/Applications")];
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    places.extend(home.map(|home| home.join("Applications")));
    let mut found = Vec::new();
    for place in places {
        let Ok(entries) = std::fs::read_dir(&place) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_PROGRAMS) {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("app") {
                continue;
            }
            let Some(stem) = path.file_stem() else {
                continue;
            };
            let name = tidy(&stem.to_string_lossy());
            let publisher = String::new();
            found.push(Program { name, publisher });
        }
    }
    found
}

#[cfg(not(any(windows, target_os = "macos")))]
fn read_programs() -> Vec<Program> {
    Vec::new()
}

/// The apps open on this computer right now, by program name, sorted: on Windows the programs
/// with a window on the desktop, on macOS the running apps from an Applications folder. Names
/// only, never window titles (which can show what a person is reading). Read on request.
pub fn open_apps() -> Vec<String> {
    let mut names = read_open_apps();
    names.retain(|name| !name.is_empty());
    names.sort_by_key(|name| name.to_lowercase());
    names.dedup_by(|later, kept| later.to_lowercase() == kept.to_lowercase());
    names.truncate(MAX_OPEN_APPS);
    names
}

/// Windows' own helpers that own windows but are not apps a person opened.
#[cfg(any(windows, test))]
const SHELL_HOSTS: &[&str] = &[
    "applicationframehost",
    "textinputhost",
    "shellexperiencehost",
    "startmenuexperiencehost",
    "searchhost",
    "searchapp",
    "lockapp",
    "widgets",
    "systemsettingsbroker",
];

/// A program's file name as an app's name: without ".exe", and File Explorer and The Nex by
/// the names people know. None for Windows' own window hosts.
#[cfg(any(windows, test))]
fn app_name(file: &str) -> Option<String> {
    let cut = file.len().saturating_sub(4);
    let stem = match file.get(cut..) {
        Some(end) if end.eq_ignore_ascii_case(".exe") => &file[..cut],
        _ => file,
    };
    let lower = stem.to_lowercase();
    if SHELL_HOSTS.contains(&lower.as_str()) {
        return None;
    }
    let name = match lower.as_str() {
        "explorer" => "File Explorer".to_string(),
        "the-nex-gui" => "The Nex".to_string(),
        _ => tidy(stem),
    };
    Some(name)
}

/// The programs that have a window on the desktop.
#[cfg(windows)]
fn read_open_apps() -> Vec<String> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate};
    let wanted: Vec<Pid> = window_owners().into_iter().map(Pid::from_u32).collect();
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&wanted), true, kind);
    let found = wanted.iter().filter_map(|pid| sys.process(*pid));
    found
        .filter_map(|p| app_name(&p.name().to_string_lossy()))
        .collect()
}

/// The processes that own a window a person can see: visible, not owned by another window,
/// not a tool window, and with a title (which is not read).
#[cfg(windows)]
fn window_owners() -> Vec<u32> {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindow, GetWindowLongW, GetWindowTextLengthW, GetWindowThreadProcessId,
        IsWindowVisible, GWL_EXSTYLE, GW_OWNER, WS_EX_TOOLWINDOW,
    };
    /// Called by EnumWindows for each top-level window; `found` is the list below.
    unsafe extern "system" fn each(window: HWND, found: LPARAM) -> BOOL {
        let found = &mut *(found as *mut Vec<u32>);
        let style = GetWindowLongW(window, GWL_EXSTYLE) as u32;
        let seen = IsWindowVisible(window) != 0
            && GetWindow(window, GW_OWNER).is_null()
            && style & WS_EX_TOOLWINDOW == 0
            && GetWindowTextLengthW(window) > 0;
        let mut pid = 0u32;
        if seen && GetWindowThreadProcessId(window, &mut pid) != 0 && !found.contains(&pid) {
            found.push(pid);
        }
        // Keep going, up to a bound.
        BOOL::from(found.len() < 1000)
    }
    let mut found: Vec<u32> = Vec::new();
    // SAFETY: the callback uses `found` only while EnumWindows runs, and nothing else does then.
    unsafe { EnumWindows(Some(each), &mut found as *mut Vec<u32> as LPARAM) };
    found
}

/// The running programs that belong to an app in an Applications folder (or the Finder).
#[cfg(target_os = "macos")]
fn read_open_apps() -> Vec<String> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, UpdateKind};
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let exes = sys.processes().values().filter_map(|p| p.exe());
    exes.filter_map(app_of_path).collect()
}

/// The app a program belongs to: the outermost ".app" bundle on its path, when that bundle is
/// in an Applications folder (or is the Finder).
#[cfg(any(target_os = "macos", test))]
fn app_of_path(exe: &Path) -> Option<String> {
    let text = exe.to_string_lossy();
    let end = text.find(".app/")?;
    let bundle = &text[..end];
    let name = bundle.rsplit('/').next()?;
    let folder = &bundle[..bundle.len() - name.len()];
    let apps = folder.ends_with("/Applications/") || folder.ends_with("/Applications/Utilities/");
    (apps || name == "Finder").then(|| tidy(name))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn read_open_apps() -> Vec<String> {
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
        assert!(!specs.drives.is_empty());
    }

    #[test]
    fn installed_programs_are_listed_tidily() {
        let programs = installed_programs();
        assert!(programs.len() <= MAX_PROGRAMS);
        for program in &programs {
            assert!(!program.name.is_empty());
            assert!(program.name.chars().count() <= MAX_PROGRAM_TEXT);
            assert!(!program.name.chars().any(char::is_control));
        }
        let names: Vec<String> = programs.iter().map(|p| p.name.to_lowercase()).collect();
        assert!(
            names.windows(2).all(|pair| pair[0] < pair[1]),
            "sorted, no repeats"
        );
        if cfg!(windows) {
            // Every Windows computer, a build machine too, lists some installed programs.
            assert!(!programs.is_empty());
        }
        let long = format!(" A\u{7}B{} ", "c".repeat(300));
        assert_eq!(tidy(&long).chars().count(), MAX_PROGRAM_TEXT);
        assert!(tidy(&long).starts_with("ABccc"));
        assert_eq!(tidy("  VALORANT\r\n"), "VALORANT");
    }

    #[test]
    fn open_apps_are_listed_by_name_only() {
        let apps = open_apps();
        assert!(apps.len() <= MAX_OPEN_APPS);
        assert!(apps
            .iter()
            .all(|a| !a.is_empty() && !a.chars().any(char::is_control)));
        assert_eq!(app_name("chrome.exe").as_deref(), Some("chrome"));
        assert_eq!(app_name("Discord.EXE").as_deref(), Some("Discord"));
        assert_eq!(app_name("explorer.exe").as_deref(), Some("File Explorer"));
        assert_eq!(app_name("ApplicationFrameHost.exe"), None);
        assert_eq!(app_name("exe").as_deref(), Some("exe"));
        let helper =
            "/Applications/Google Chrome.app/Contents/Frameworks/Helper.app/Contents/MacOS/x";
        assert_eq!(
            app_of_path(Path::new(helper)).as_deref(),
            Some("Google Chrome")
        );
        let finder = "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder";
        assert_eq!(app_of_path(Path::new(finder)).as_deref(), Some("Finder"));
        let daemon = "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock";
        assert_eq!(app_of_path(Path::new(daemon)), None);
        assert_eq!(app_of_path(Path::new("/usr/sbin/sshd")), None);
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
        assert!(is_integrated("AMD Radeon(TM) Graphics"));
        assert!(is_integrated("Intel(R) Iris(R) Xe Graphics"));
        assert!(!is_integrated("NVIDIA GeForce RTX 4060 Laptop GPU"));
        assert!(!is_integrated("AMD Radeon RX 7600S"));
        let item = serde_json::json!({"sppci_model": "Apple M2", "sppci_cores": "10"});
        assert_eq!(mac_gpu(&item).unwrap().vram_gb, None);
        let item = serde_json::json!({"sppci_model": " Radeon Pro ", "spdisplays_vram": "4 GB"});
        let gpu = mac_gpu(&item).unwrap();
        assert_eq!((gpu.name.as_str(), gpu.vram_gb), ("Radeon Pro", Some(4.0)));
    }
}
