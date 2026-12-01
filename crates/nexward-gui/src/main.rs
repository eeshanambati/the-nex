#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
mod camera;

/// The console's single command. The wearable and mesh operations are simulations in
/// nexward-core; the `link_*` operations run the real alert link on the local network.
#[tauri::command]
async fn nexward(op: String, request: serde_json::Value) -> Result<serde_json::Value, String> {
    nexward_core::console::handle(&op, &request)
}

fn main() {
    tauri::Builder::default()
        .setup(|_app| {
            // On a Mac the web view only sees "denied" until the app itself asks for the camera.
            #[cfg(target_os = "macos")]
            std::thread::spawn(|| {
                let _ = camera::ensure_access();
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![nexward])
        .run(tauri::generate_context!())
        .expect("failed to start the NexWard console");
}
