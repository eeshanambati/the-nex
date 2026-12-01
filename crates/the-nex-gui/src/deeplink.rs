//! sprint F6: thenex:// link on Windows.
//!
//! The website's "Open The Nex" button (thenex://open) starts `the-nex-gui.exe "thenex://..."`
//! on Windows (the installer registers the link). A link only brings The Nex's window forward:
//! the address is checked against a short fixed list and is never used for anything else, so a
//! web page can't pass data into the app. Anything that is not exactly one of the fixed forms is
//! ignored and the app does nothing at all.
//!
//! If The Nex is already open, the new copy asks it to come forward through a named event and
//! exits at once, so a link never starts a second dashboard. macOS handles links in menubar.rs.

/// Pages a link may name. The window comes forward on its usual page: the name is not used.
const LINK_PAGES: &[&str] = &["open", "overview", "activity", "settings"];
const SCHEME: &str = "thenex:";
const LINK_PREFIX: &str = "thenex://";
/// Real links are short; anything longer is ignored without looking further.
const MAX_LINK_LEN: usize = 64;

/// True only for `thenex://<page>` or `thenex://<page>/` with a page from the fixed list.
/// The scheme may be in any case (browsers differ); the page must be exact lower case, and no
/// query, fragment, extra path, user name or port is allowed.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_allowed_link(link: &str) -> bool {
    if link.len() > MAX_LINK_LEN {
        return false;
    }
    let Some(head) = link.get(..LINK_PREFIX.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(LINK_PREFIX) {
        return false;
    }
    let rest = &link[LINK_PREFIX.len()..];
    let page = rest.strip_suffix('/').unwrap_or(rest);
    LINK_PAGES.contains(&page)
}

/// What the command line asks for.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub enum LinkStart {
    /// No link: an ordinary start.
    NoLink,
    /// A fixed, allowed link: bring the window forward (or start normally).
    Allowed,
    /// A link that is not on the list, or a link with anything else next to it: do nothing.
    Ignored,
}

/// Looks at the program's arguments (without the program name). A link must be the only
/// argument, so nothing can be slipped in next to it.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn link_start(args: &[String]) -> LinkStart {
    let has_link = args.iter().any(|a| {
        a.trim_start()
            .get(..SCHEME.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(SCHEME))
    });
    if !has_link {
        return LinkStart::NoLink;
    }
    match args {
        [only] if is_allowed_link(only) => LinkStart::Allowed,
        _ => LinkStart::Ignored,
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use tauri::{AppHandle, Manager};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

    /// Per sign-in session, so a link only ever reaches the copy on the same desktop.
    const SHOW_EVENT: &str = "Local\\TheNexGui.ShowWindow";

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(Some(0)).collect()
    }

    /// Asks an already open copy to come forward. False when none is open.
    pub fn tell_running_copy() -> bool {
        let name = wide(SHOW_EVENT);
        // SAFETY: plain Win32 calls with a valid NUL-terminated name; the handle is closed.
        unsafe {
            let event = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
            if event.is_null() {
                return false;
            }
            // Pass on this copy's right to take the foreground (it was just started by a click),
            // so the open copy's window can come to the front instead of only flashing.
            AllowSetForegroundWindow(ASFW_ANY);
            let told = SetEvent(event) != 0;
            CloseHandle(event);
            told
        }
    }

    /// Lets a later link bring this copy's window forward. Errors only mean links start
    /// a new copy instead, as before.
    pub fn listen(app: AppHandle) {
        let name = wide(SHOW_EVENT);
        // SAFETY: auto-reset, initially unsignalled event with a valid name. The handle is kept
        // for the life of the app (the waiting thread uses it until the process ends).
        let event: HANDLE = unsafe { CreateEventW(ptr::null(), 0, 0, name.as_ptr()) };
        if event.is_null() {
            return;
        }
        let raw = event as usize;
        let spawned = std::thread::Builder::new()
            .name("thenex-link".to_string())
            .spawn(move || {
                let event = raw as HANDLE;
                // SAFETY: the handle stays open for the life of the process.
                while unsafe { WaitForSingleObject(event, INFINITE) } == WAIT_OBJECT_0 {
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.unminimize();
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            });
        if spawned.is_err() {
            // SAFETY: the handle came from CreateEventW above and nothing else uses it.
            unsafe {
                CloseHandle(event);
            }
        }
    }
}

/// Call first in main(). True means this copy has nothing more to do and must exit: the link
/// was not an allowed one, or an open copy was asked to come forward.
#[cfg(windows)]
pub fn handled_before_start() -> bool {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match link_start(&args) {
        LinkStart::NoLink => false,
        LinkStart::Ignored => true,
        LinkStart::Allowed => win::tell_running_copy(),
    }
}

#[cfg(windows)]
pub use win::listen;

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_the_fixed_links_are_allowed() {
        for good in [
            "thenex://open",
            "thenex://open/",
            "THENEX://open",
            "TheNex://overview",
            "thenex://activity",
            "thenex://settings/",
        ] {
            assert!(is_allowed_link(good), "{good}");
        }
    }

    #[test]
    fn anything_else_is_ignored() {
        for bad in [
            "",
            "thenex:",
            "thenex://",
            "thenex:open",
            "thenex:/open",
            "thenex://OPEN",
            "thenex://open//",
            "thenex://open/x",
            "thenex://open?x=1",
            "thenex://open#token",
            "thenex://user@open",
            "thenex://open:80",
            "thenex://open/../settings",
            "thenex://open%2F",
            "thenex://aegismesh",
            "thenex://startup",
            " thenex://open",
            "thenex://open ",
            "https://the-nex.vercel.app",
            "file:///C:/Windows/System32/cmd.exe",
            "thenex://ope\u{e9}n",
            "thenex\u{e9}://open",
        ] {
            assert!(!is_allowed_link(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_huge_link_is_ignored_quickly() {
        let huge = format!("thenex://open/{}", "a".repeat(1_000_000));
        assert!(!is_allowed_link(&huge));
        assert_eq!(link_start(&args(&[huge.as_str()])), LinkStart::Ignored);
    }

    #[test]
    fn a_link_must_be_the_only_argument() {
        assert_eq!(link_start(&args(&[])), LinkStart::NoLink);
        assert_eq!(link_start(&args(&["--something"])), LinkStart::NoLink);
        assert_eq!(link_start(&args(&["thenex://open"])), LinkStart::Allowed);
        assert_eq!(link_start(&args(&["thenex://evil"])), LinkStart::Ignored);
        assert_eq!(link_start(&args(&["THENEX:open"])), LinkStart::Ignored);
        assert_eq!(
            link_start(&args(&["thenex://open", "--fresh-data"])),
            LinkStart::Ignored
        );
        assert_eq!(
            link_start(&args(&["--fresh-data", "thenex://open"])),
            LinkStart::Ignored
        );
        assert_eq!(link_start(&args(&[" thenex://open"])), LinkStart::Ignored);
    }
}
