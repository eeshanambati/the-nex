//! sprint F14: the leftovers helper beside a quarantined file. Read-only: it looks up, in the
//! list that Startup change alerts remember, the entries that still mention where the file used
//! to be, so the person knows what may try to start it again. Nothing is turned off here; the
//! one-click "turn this off" is not active yet.

use serde::Serialize;
use the_nex_core::config::Engine;
use the_nex_core::startup_watch::{self, Entry};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Leftover {
    pub name: String,
    /// In plain words ("a Run entry in the registry", "a launch agent"...).
    pub place: String,
    pub location: String,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Leftovers {
    /// Startup change alerts are on and have a remembered list to look in.
    pub ready: bool,
    pub entries: Vec<Leftover>,
}

fn view(entry: &Entry) -> Leftover {
    Leftover {
        name: entry.name.clone(),
        place: startup_watch::plain_kind(&entry.kind).to_string(),
        location: entry.location.clone(),
        command: entry.command(),
    }
}

#[tauri::command]
pub async fn startup_leftovers(original_path: String) -> Result<Leftovers, String> {
    crate::blocking(move || {
        let cfg = crate::config();
        let on = cfg.engine_enabled(Engine::StartupWatch);
        let path = startup_watch::snapshot_path(&cfg);
        if !on || startup_watch::load_snapshot(&path).is_none() {
            return Ok(Leftovers {
                ready: false,
                entries: Vec::new(),
            });
        }
        let entries = startup_watch::leftovers_of(&cfg, &original_path);
        Ok(Leftovers {
            ready: true,
            entries: entries.iter().map(view).collect(),
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leftover_is_shown_in_plain_words() {
        let entry = Entry {
            name: "Updater".into(),
            kind: "run_key".into(),
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            program: Some(r"C:\Users\Kid\AppData\Roaming\Updater\upd.exe".into()),
            arguments: vec!["--silent".into()],
            line: None,
        };
        let shown = view(&entry);
        assert_eq!(shown.place, "a Run entry in the registry");
        assert_eq!(
            shown.command,
            r"C:\Users\Kid\AppData\Roaming\Updater\upd.exe --silent"
        );
    }
}
