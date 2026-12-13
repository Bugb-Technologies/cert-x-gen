use tauri::Manager;

/// Who is signed in: the session file in the app's data directory.
fn user(app: &tauri::AppHandle) -> Option<String> {
    let dir = app.path().app_data_dir().ok()?;
    let text = std::fs::read_to_string(dir.join("session.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v["user"].as_str().map(str::to_string)
}

fn body(id: &str) -> Option<(&'static str, &'static str)> {
    match id {
        "n-1" => Some(("alice", "owner=alice diary=alice-diary-5512")),
        "n-2" => Some(("bob", "owner=bob diary=bob-diary-7730")),
        _ => None,
    }
}

/// Any signed-in user may read any note: the flaw.
#[tauri::command]
fn note(app: tauri::AppHandle, id: String) -> Result<String, String> {
    user(&app).ok_or("signed out")?;
    body(&id).map(|(_, b)| b.to_string()).ok_or("no such note".into())
}

/// Only the owner may read a note.
#[tauri::command]
fn safe_note(app: tauri::AppHandle, id: String) -> Result<String, String> {
    let who = user(&app).ok_or("signed out")?;
    match body(&id) {
        Some((owner, b)) if owner == who => Ok(b.to_string()),
        Some(_) => Err("denied".into()),
        None => Err("no such note".into()),
    }
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![note, safe_note])
        .run(tauri::generate_context!())
        .expect("run");
}
