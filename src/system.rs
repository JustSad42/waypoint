//! Small Windows chores: folders, single instance, signals between the two processes, startup task, Tailscale.
use std::collections::BTreeSet;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows_sys::Win32::System::Threading::{CreateEventW, CreateMutexW, OpenMutexW, SetEvent};
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow, ShowWindow, SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION, SW_RESTORE};

const NO_WINDOW: u32 = 0x0800_0000;
pub const AGENT: &str = "Agent";
pub const WINDOW: &str = "Window";
pub const WATCH: &str = "Watch";

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// `WAYPOINT_DIR` points a test copy at its own settings and signals.
pub fn data_dir() -> PathBuf {
    std::env::var_os("WAYPOINT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("Waypoint"))
}

fn object(name: &str) -> Vec<u16> {
    let test = std::env::var_os("WAYPOINT_DIR").map_or("", |_| "Test.");
    wide(&format!("Local\\Waypoint.{test}{name}"))
}

/// Claims `name` for this process's lifetime; false when another process holds it.
pub fn claim(name: &str) -> bool {
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, object(name).as_ptr());
        !handle.is_null() && GetLastError() != ERROR_ALREADY_EXISTS
    }
}

pub fn is_claimed(name: &str) -> bool {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let handle = OpenMutexW(SYNCHRONIZE, 0, object(name).as_ptr());
        if handle.is_null() {
            return false;
        }
        windows_sys::Win32::Foundation::CloseHandle(handle);
        true
    }
}

/// An auto-reset event both processes can open.
pub fn event(name: &str) -> HANDLE {
    unsafe { CreateEventW(std::ptr::null(), 0, 0, object(name).as_ptr()) }
}

pub fn signal(name: &str) {
    unsafe {
        let e = event(name);
        SetEvent(e);
        windows_sys::Win32::Foundation::CloseHandle(e);
    }
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// Starts this program again with administrator rights (Windows asks the user).
pub fn elevate(args: &[String]) {
    let Ok(exe) = std::env::current_exe() else { return };
    let (verb, exe, args) = (wide("runas"), wide(&exe.to_string_lossy()), wide(&args.join(" ")));
    unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), exe.as_ptr(), args.as_ptr(), std::ptr::null(), 1) };
}

/// Starts this program again; returns the new process's number.
pub fn start(args: &[&str]) -> std::io::Result<u32> {
    Command::new(std::env::current_exe()?).args(args).creation_flags(NO_WINDOW).spawn().map(|c| c.id())
}

pub fn start_self(arg: &str) -> std::io::Result<u32> {
    start(&[arg])
}

/// Sleeps until process `pid` ends. True when it did not end cleanly (exit code 0).
pub fn wait_for_crash(pid: u32) -> bool {
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION};
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        WaitForSingleObject(handle, INFINITE);
        let mut code = 0;
        let ok = GetExitCodeProcess(handle, &mut code) != 0;
        windows_sys::Win32::Foundation::CloseHandle(handle);
        ok && code != 0
    }
}

pub fn focus_window() {
    unsafe {
        let window = FindWindowW(std::ptr::null(), wide("Waypoint").as_ptr());
        if !window.is_null() {
            ShowWindow(window, SW_RESTORE);
            SetForegroundWindow(window);
        }
    }
}

pub fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program).args(args).creation_flags(NO_WINDOW).output().map_err(|e| format!("Couldn't run {program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn system32(tool: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"{root}\System32\{tool}")
}

pub fn powershell(script: &str) -> Result<String, String> {
    run(&system32(r"WindowsPowerShell\v1.0\powershell.exe"), &["-NoProfile", "-NonInteractive", "-Command", script])
}

/// The startup task and the name rules are labelled with this; a test copy uses its own label.
fn tag() -> &'static str {
    if std::env::var_os("WAYPOINT_DIR").is_some() { "WaypointTest" } else { "Waypoint" }
}

pub fn autostart_enabled() -> bool {
    run(&system32("schtasks.exe"), &["/Query", "/TN", tag()]).is_ok()
}

/// A logon task with highest rights starts the background process without a prompt.
pub fn set_autostart(on: bool) -> Result<(), String> {
    if !on {
        if !autostart_enabled() {
            return Ok(());
        }
        return run(&system32("schtasks.exe"), &["/Delete", "/TN", tag(), "/F"]).map(drop);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.to_string_lossy().replace('\'', "''");
    powershell(&format!(
        "$ErrorActionPreference='Stop'; $me=[Security.Principal.WindowsIdentity]::GetCurrent().Name; \
         Register-ScheduledTask -TaskName {task} -Force \
         -Action (New-ScheduledTaskAction -Execute '{exe}' -Argument '--agent') \
         -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $me) \
         -Principal (New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Highest) \
         -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0)",
        task = tag()
    ))
    .map(drop)
}

fn tailscale(args: &[&str]) -> Result<String, String> {
    let dir = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    run(&format!(r"{dir}\Tailscale\tailscale.exe"), args)
}

#[derive(Default, Clone)]
pub struct ExitNode {
    pub name: String,
    pub address: String,
}

/// The exit node in use, else the first one the tailnet offers.
pub fn exit_node() -> Option<ExitNode> {
    let json: serde_json::Value = serde_json::from_str(&tailscale(&["status", "--json"]).ok()?).ok()?;
    let peers = json["Peer"].as_object()?;
    let pick = peers
        .values()
        .find(|p| p["ExitNode"] == true)
        .or_else(|| peers.values().find(|p| p["ExitNodeOption"] == true && p["Online"] == true))?;
    Some(ExitNode {
        name: pick["HostName"].as_str()?.into(),
        address: pick["TailscaleIPs"][0].as_str()?.into(),
    })
}

pub fn use_exit_node(address: &str) -> Result<(), String> {
    tailscale(&["set", &format!("--exit-node={address}"), "--exit-node-allow-lan-access=true"]).map(drop)
}

/// The file names of the running programs, lower case.
pub fn processes() -> Vec<String> {
    snapshot().into_iter().map(|p| p.2).collect()
}

/// Every running program's number and its parent's.
pub fn process_tree() -> Vec<(u32, u32)> {
    snapshot().into_iter().map(|p| (p.0, p.1)).collect()
}

fn snapshot() -> Vec<(u32, u32, String)> {
    let mut found = vec![];
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return found;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry);
        while more != 0 {
            let end = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
            found.push((entry.th32ProcessID, entry.th32ParentProcessID, String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase()));
            more = Process32NextW(snapshot, &mut entry);
        }
        windows_sys::Win32::Foundation::CloseHandle(snapshot);
    }
    found
}

/// Tells Windows to send lookups for `namespaces` to Waypoint, replacing what it was told before. If Waypoint
/// isn't answering, Windows falls back to Tailscale's own DNS server.
pub fn set_name_rules(namespaces: &BTreeSet<String>) -> Result<(), String> {
    let tag = tag();
    // Only characters a host name can hold ever reach the script.
    let list: Vec<String> = namespaces
        .iter()
        .filter(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)))
        .map(|n| format!("'{n}'"))
        .collect();
    let mut script = format!("$ErrorActionPreference='Stop'; Get-DnsClientNrptRule | Where-Object Comment -eq '{tag}' | Remove-DnsClientNrptRule -Force; ");
    if !list.is_empty() {
        script += &format!("Add-DnsClientNrptRule -Namespace {} -NameServers '{}','100.100.100.100' -Comment '{tag}'; ", list.join(","), crate::dns::LISTEN);
    }
    script += "Clear-DnsClientCache";
    powershell(&script).map(drop)
}

/// What a program printed, whether or not it succeeded.
pub fn output(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).creation_flags(NO_WINDOW).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A running program's full path; empty when Windows won't say.
pub fn process_path(pid: u32) -> String {
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return String::new();
        }
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) != 0;
        windows_sys::Win32::Foundation::CloseHandle(handle);
        if ok { String::from_utf16_lossy(&buffer[..length as usize]) } else { String::new() }
    }
}

/// The programs League of Legends is made of, from the list the Riot client keeps.
pub fn league_programs() -> Vec<String> {
    let data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let json = std::fs::read_to_string(format!(r"{data}\Riot Games\RiotClientInstalls.json")).unwrap_or_default();
    league_candidates(&json).into_iter().filter(|p| std::path::Path::new(p).is_file()).collect()
}

fn league_candidates(json: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let slashes = |p: &str| p.replace('/', "\\");
    let mut out: Vec<String> = v["rc_default"].as_str().map(slashes).into_iter().collect();
    for folder in v["associated_client"].as_object().into_iter().flatten().map(|f| slashes(f.0)).filter(|f| f.to_ascii_lowercase().contains("league")) {
        let folder = folder.trim_end_matches('\\');
        out.push(format!(r"{folder}\LeagueClient.exe"));
        out.push(format!(r"{folder}\Game\League of Legends.exe"));
    }
    out
}

/// False when the user switched animations off in Windows.
pub fn animations_wanted() -> bool {
    let mut on: i32 = 1;
    unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&mut on as *mut i32).cast(), 0) };
    on != 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_league_in_the_riot_list() {
        let json = r#"{"rc_default":"C:/Riot Games/Riot Client/RiotClientServices.exe","associated_client":{"C:/Riot Games/League of Legends/":"x","C:/Riot Games/VALORANT/live/":"x"}}"#;
        assert_eq!(
            super::league_candidates(json),
            [r"C:\Riot Games\Riot Client\RiotClientServices.exe", r"C:\Riot Games\League of Legends\LeagueClient.exe", r"C:\Riot Games\League of Legends\Game\League of Legends.exe"]
        );
        assert!(super::league_candidates("nonsense").is_empty());
    }
}
