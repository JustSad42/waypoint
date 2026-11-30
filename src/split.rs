//! Per-program routing: controls Mullvad's signed split tunnel driver (third-party/split-tunnel/NOTICE.txt).
//! The driver ties the chosen programs, and the programs they start, to the normal connection's address; a
//! firewall permit for that address (see `wfp::AppPermit`) gets them past Tailscale's kill switch.
use crate::{system, wfp};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::{io, mem::size_of, ptr::null};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, QueryDosDeviceW, OPEN_EXISTING};
use windows_sys::Win32::System::ProcessStatus::K32GetProcessImageFileNameW;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_sys::Win32::System::IO::DeviceIoControl;

const SERVICE: &str = "waypoint-split";
/// Mullvad's own app uses the same driver under this name; only one can be loaded.
const THEIRS: &str = "mullvad-split-tunnel";
const DEVICE: &str = r"\\.\MULLVADSPLITTUNNEL";
/// The one file we are willing to load.
const SHA256: &str = "10cf25bbcfe51fd663a1fec88a98e9b858f3a579589bb2ec496b66e4fdd1b201";

const fn code(function: u32, method: u32) -> u32 {
    (0x8000 << 16) | (function << 2) | method
}
const INITIALIZE: u32 = code(1, 0);
const REGISTER_PROCESSES: u32 = code(3, 0);
const REGISTER_ADDRESSES: u32 = code(4, 0);
const SET_CONFIGURATION: u32 = code(6, 0);
const GET_STATE: u32 = code(9, 0);
const RESET: u32 = code(11, 3);
const STARTED: u64 = 1;
const ENGAGED: u64 = 4;

/// Addresses of the two connections. Unspecified means "not there".
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Addresses {
    pub exit4: Ipv4Addr,
    pub direct4: Ipv4Addr,
    pub exit6: Ipv6Addr,
    pub direct6: Ipv6Addr,
}

impl Addresses {
    fn bytes(&self) -> Vec<u8> {
        [&self.exit4.octets()[..], &self.direct4.octets(), &self.exit6.octets(), &self.direct6.octets()].concat()
    }
}

fn put(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// The driver's "list of strings" layout: header (count, total), fixed-size entries, then the UTF-16 text.
/// `fixed` writes an entry's leading fields; `at` is where its (text offset, text length) pair goes.
fn pack<T>(items: &[T], size: usize, at: usize, text: impl Fn(&T) -> &str, fixed: impl Fn(&T, &mut [u8])) -> Vec<u8> {
    let strings: Vec<Vec<u8>> = items.iter().map(|i| text(i).encode_utf16().flat_map(u16::to_le_bytes).collect()).collect();
    let base = 16 + items.len() * size;
    // The driver wants the text area to start inside the buffer, even when it holds nothing.
    let total = base + strings.iter().map(Vec::len).sum::<usize>().max(2);
    let mut out = vec![0u8; total];
    put(&mut out, 0, items.len() as u64);
    put(&mut out, 8, total as u64);
    let mut offset = 0;
    for (i, (item, string)) in items.iter().zip(&strings).enumerate() {
        let entry = &mut out[16 + i * size..16 + (i + 1) * size];
        fixed(item, entry);
        if !string.is_empty() {
            put(entry, at, offset as u64);
            entry[at + 8..at + 10].copy_from_slice(&(string.len() as u16).to_le_bytes());
            out[base + offset..base + offset + string.len()].copy_from_slice(string);
            offset += string.len();
        }
    }
    out
}

struct Process {
    id: u32,
    parent: u32,
    started: u64,
    image: String,
}

fn process_list(processes: &[Process]) -> Vec<u8> {
    pack(processes, 32, 16, |p| &p.image, |p, entry| {
        put(entry, 0, p.id.into());
        put(entry, 8, p.parent.into());
    })
}

fn configuration(images: &[String]) -> Vec<u8> {
    pack(images, 16, 0, |s| s, |_, _| {})
}

/// A parent that started after its child is another program that got a recycled number.
fn forget_false_parents(processes: &mut [Process]) {
    let started: std::collections::HashMap<u32, u64> = processes.iter().map(|p| (p.id, p.started)).collect();
    for p in processes {
        if !started.get(&p.parent).is_some_and(|&t| t != 0 && t < p.started) {
            p.parent = 0;
        }
    }
}

fn processes() -> Vec<Process> {
    let mut list: Vec<Process> = system::process_tree()
        .into_iter()
        .filter_map(|(id, parent)| unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
            if handle.is_null() {
                return None;
            }
            let mut name = [0u16; 1024];
            let n = K32GetProcessImageFileNameW(handle, name.as_mut_ptr(), name.len() as u32) as usize;
            let mut times: [FILETIME; 4] = std::mem::zeroed();
            let [a, b, c, d] = &mut times;
            let ok = GetProcessTimes(handle, a, b, c, d) != 0;
            CloseHandle(handle);
            let started = if ok { (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime) } else { 0 };
            Some(Process { id, parent, started, image: String::from_utf16_lossy(&name[..n.min(name.len())]) })
        })
        .collect();
    forget_false_parents(&mut list);
    list
}

/// `C:\x\y.exe` as the kernel names it: `\Device\HarddiskVolume3\x\y.exe`.
pub fn device_path(path: &Path) -> io::Result<String> {
    let full = std::fs::canonicalize(path)?.to_string_lossy().into_owned();
    let plain = full.strip_prefix(r"\\?\").unwrap_or(&full);
    let (drive, rest) = plain.split_at_checked(2).filter(|(d, _)| d.ends_with(':')).ok_or_else(|| io::Error::other("Only programs on a local drive can be chosen."))?;
    let mut target = [0u16; 1024];
    if unsafe { QueryDosDeviceW(system::wide(drive).as_ptr(), target.as_mut_ptr(), target.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = target.iter().position(|c| *c == 0).unwrap_or(0);
    Ok(format!("{}{rest}", String::from_utf16_lossy(&target[..end])))
}

/// The driver beside this program, if it is exactly the expected file.
fn driver_file() -> Result<PathBuf, String> {
    use sha2::{Digest, Sha256};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let folder = exe.parent().ok_or("no program folder")?;
    // the second place is a build run from its source folder
    let file = [folder.join("driver"), folder.join(r"..\..\driver")]
        .into_iter()
        .map(|d| d.join("mullvad-split-tunnel.sys"))
        .find(|f| f.is_file())
        .ok_or("The driver file is missing. Install Waypoint again.")?;
    let file = std::fs::canonicalize(file).map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&file).map_err(|e| e.to_string())?;
    let got: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if got != SHA256 {
        return Err("The driver file isn't the expected one, so it wasn't loaded.".into());
    }
    let text = file.to_string_lossy();
    Ok(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text)))
}

struct Service(SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> io::Result<Service> {
    let handle = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) };
    if handle.is_null() { Err(io::Error::last_os_error()) } else { Ok(Service(handle)) }
}

fn open_service(manager: &Service, name: &str) -> Option<Service> {
    let handle = unsafe { OpenServiceW(manager.0, system::wide(name).as_ptr(), SERVICE_ALL_ACCESS) };
    (!handle.is_null()).then_some(Service(handle))
}

fn running(service: &Service) -> bool {
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    unsafe { QueryServiceStatus(service.0, &mut status) != 0 && status.dwCurrentState != SERVICE_STOPPED }
}

fn load() -> Result<(), String> {
    let file = driver_file()?;
    let manager = manager().map_err(|e| e.to_string())?;
    if open_service(&manager, THEIRS).is_some_and(|s| running(&s)) {
        return Err("Mullvad VPN's own copy of the driver is running. Close Mullvad VPN to use this.".into());
    }
    let path = system::wide(&file.to_string_lossy());
    let service = match open_service(&manager, SERVICE) {
        Some(s) => {
            // an earlier installation may have left another path
            let keep = SERVICE_NO_CHANGE;
            unsafe { ChangeServiceConfigW(s.0, keep, SERVICE_DEMAND_START, keep, path.as_ptr(), null(), std::ptr::null_mut(), null(), null(), null(), null()) };
            s
        }
        None => {
            let name = system::wide(SERVICE);
            let shown = system::wide("Waypoint per-program routing");
            let handle = unsafe {
                CreateServiceW(manager.0, name.as_ptr(), shown.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, path.as_ptr(), null(), std::ptr::null_mut(), null(), null(), null())
            };
            if handle.is_null() {
                return Err(format!("Couldn't install the driver: {}", io::Error::last_os_error()));
            }
            Service(handle)
        }
    };
    if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
        let e = unsafe { GetLastError() };
        if e != 1056 {
            // 1056 = already running
            return Err(format!("Windows didn't load the driver: {}", io::Error::from_raw_os_error(e as i32)));
        }
    }
    Ok(())
}

/// The driver's device, which only one program can hold at a time.
struct Device(HANDLE);

unsafe impl Send for Device {}

impl Drop for Device {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Device {
    fn open() -> io::Result<Device> {
        let handle = unsafe { CreateFileW(system::wide(DEVICE).as_ptr(), 0xC000_0000, 0, null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if handle == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(Device(handle)) }
    }

    fn control(&self, what: &str, code: u32, input: &[u8], output: &mut [u8]) -> Result<(), String> {
        let mut returned = 0;
        let ok = unsafe {
            DeviceIoControl(self.0, code, input.as_ptr().cast(), input.len() as u32, output.as_mut_ptr().cast(), output.len() as u32, &mut returned, std::ptr::null_mut())
        };
        if ok == 0 { Err(format!("The driver refused to {what}: {}", io::Error::last_os_error())) } else { Ok(()) }
    }

    fn state(&self) -> Result<u64, String> {
        let mut out = [0u8; 8];
        self.control("report its state", GET_STATE, &[], &mut out)?;
        Ok(u64::from_le_bytes(out))
    }
}

/// An engaged driver. Dropping it (not a crash) puts everything back.
pub struct Split {
    device: Device,
    addresses: Addresses,
    images: Vec<String>,
    _permit: wfp::AppPermit,
}

impl Split {
    pub fn start(addresses: Addresses, images: Vec<String>) -> Result<Split, String> {
        let result = Split::engage(addresses, images);
        if result.is_err() {
            remove();
        }
        result
    }

    fn engage(addresses: Addresses, images: Vec<String>) -> Result<Split, String> {
        load()?;
        let device = Device::open().map_err(|e| format!("Couldn't open the driver: {e}"))?;
        if device.state()? != STARTED {
            device.control("reset", RESET, &[], &mut [])?;
        }
        let permit = wfp::AppPermit::open(addresses.direct4, addresses.direct6).map_err(|e| format!("Couldn't set up the firewall: {e}"))?;
        device.control("start", INITIALIZE, &wfp::driver_sublayers(), &mut [])?;
        device.control("list the running programs", REGISTER_PROCESSES, &process_list(&processes()), &mut [])?;
        device.control("take the addresses", REGISTER_ADDRESSES, &addresses.bytes(), &mut [])?;
        device.control("take the program list", SET_CONFIGURATION, &configuration(&images), &mut [])?;
        match device.state()? {
            ENGAGED => Ok(Split { device, addresses, images, _permit: permit }),
            other => Err(format!("The driver didn't start routing (state {other}).")),
        }
    }

    /// Follows changes of address or program list.
    pub fn update(&mut self, addresses: Addresses, images: Vec<String>) -> Result<(), String> {
        if addresses != self.addresses {
            self._permit = wfp::AppPermit::open(addresses.direct4, addresses.direct6).map_err(|e| e.to_string())?;
            self.device.control("take the new addresses", REGISTER_ADDRESSES, &addresses.bytes(), &mut [])?;
            self.addresses = addresses;
        }
        if images != self.images {
            self.device.control("take the new program list", SET_CONFIGURATION, &configuration(&images), &mut [])?;
            self.images = images;
        }
        Ok(())
    }
}

impl Drop for Split {
    fn drop(&mut self) {
        let _ = self.device.control("reset", RESET, &[], &mut []);
        // The service can only stop once the device is closed; `remove` opens it again to be sure it is reset.
        unsafe { CloseHandle(self.device.0) };
        self.device.0 = INVALID_HANDLE_VALUE;
        remove();
    }
}

/// Takes the driver out and deletes its firewall rules. Safe to call when nothing is installed.
pub fn remove() {
    let Ok(manager) = manager() else { return };
    let Some(service) = open_service(&manager, SERVICE) else {
        wfp::AppPermit::remove();
        return;
    };
    if running(&service) {
        if let Ok(device) = Device::open() {
            if device.state().is_ok_and(|s| s != STARTED) {
                let _ = device.control("reset", RESET, &[], &mut []);
            }
        }
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
        for _ in 0..50 {
            if !running(&service) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    unsafe { DeleteService(service.0) };
    wfp::AppPermit::remove();
}

const _: () = assert!(size_of::<u64>() == size_of::<usize>(), "the driver's layouts are 64-bit");

#[cfg(test)]
mod tests {
    use super::*;

    fn at(b: &[u8], i: usize) -> u64 {
        u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
    }

    #[test]
    fn control_codes_match_the_driver() {
        assert_eq!((INITIALIZE, GET_STATE, RESET), (0x8000_0004, 0x8000_0024, 0x8000_002F));
    }

    #[test]
    fn program_lists_have_the_drivers_layout() {
        let b = configuration(&["ab".into(), "cde".into()]);
        assert_eq!((at(&b, 0), at(&b, 8), b.len()), (2, 58, 58)); // 16 + 2*16 + 10
        assert_eq!((at(&b, 16), u16::from_le_bytes([b[24], b[25]])), (0, 4));
        assert_eq!((at(&b, 32), u16::from_le_bytes([b[40], b[41]])), (4, 6));
        assert_eq!(&b[48..52], [b'a', 0, b'b', 0]);

        let list = [Process { id: 4, parent: 0, started: 1, image: String::new() }, Process { id: 9, parent: 4, started: 2, image: "x".into() }];
        let b = process_list(&list);
        assert_eq!((at(&b, 0), b.len()), (2, 82)); // 16 + 2*32 + 2
        assert_eq!((at(&b, 48), at(&b, 56), at(&b, 64), u16::from_le_bytes([b[72], b[73]])), (9, 4, 0, 2));
        // no text at all still leaves room after the entries
        assert_eq!(process_list(&list[..1]).len(), 50);
    }

    #[test]
    fn recycled_parent_numbers_are_dropped() {
        let p = |id, parent, started| Process { id, parent, started, image: String::new() };
        let mut list = [p(1, 0, 10), p(2, 1, 20), p(3, 1, 5), p(4, 99, 30)];
        forget_false_parents(&mut list);
        assert_eq!(list.map(|p| p.parent), [0, 1, 0, 0]);
    }

    #[test]
    fn addresses_pack_in_order() {
        let a = Addresses { exit4: [100, 1, 2, 3].into(), direct4: [192, 168, 0, 2].into(), exit6: Ipv6Addr::LOCALHOST, direct6: Ipv6Addr::UNSPECIFIED };
        let b = a.bytes();
        assert_eq!((b.len(), &b[..8], b[23], b[39]), (40, &[100, 1, 2, 3, 192, 168, 0, 2][..], 1, 0));
    }
}
