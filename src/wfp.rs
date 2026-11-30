//! Lets chosen destinations past Tailscale's exit-node kill switch.
use crate::rules::Prefix;
use std::collections::{BTreeMap, BTreeSet};
use std::{io, mem::zeroed, net::IpAddr, ptr::null};
use windows_sys::core::GUID;
use windows_sys::Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*};

/// An open filtering engine session. In a dynamic one Windows drops everything added when it closes.
struct Engine(HANDLE);

// The engine handle may be used from any thread; callers serialise access.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    fn open(dynamic: bool) -> io::Result<Self> {
        unsafe {
            let mut session: FWPM_SESSION0 = zeroed();
            session.flags = if dynamic { FWPM_SESSION_FLAG_DYNAMIC } else { 0 };
            let mut engine: HANDLE = zeroed();
            // 10 = RPC_C_AUTHN_WINNT
            check(FwpmEngineOpen0(null(), 10, null(), &session, &mut engine))?;
            Ok(Engine(engine))
        }
    }

    fn sublayer(&self, key: GUID, weight: u16) -> io::Result<()> {
        let mut name = crate::system::wide("Waypoint");
        unsafe {
            let mut layer: FWPM_SUBLAYER0 = zeroed();
            layer.subLayerKey = key;
            layer.displayData.name = name.as_mut_ptr();
            layer.weight = weight;
            // Already there (FWP_E_ALREADY_EXISTS) is fine.
            match FwpmSubLayerAdd0(self.0, &layer, zeroed()) {
                0x8032_0009 => Ok(()),
                code => check(code),
            }
        }
    }

    /// Hard permit for outbound connections only: inbound stays under the normal firewall. `field` says which
    /// end of the connection `p` describes.
    fn permit(&self, sublayer: GUID, field: GUID, p: Prefix, key: Option<GUID>) -> io::Result<u64> {
        let mut name = crate::system::wide("Waypoint direct");
        unsafe {
            // Both live until the filter is added.
            let mut range4: FWP_V4_ADDR_AND_MASK = zeroed();
            let mut range6: FWP_V6_ADDR_AND_MASK = zeroed();
            let mut cond: FWPM_FILTER_CONDITION0 = zeroed();
            cond.fieldKey = field;
            cond.matchType = FWP_MATCH_EQUAL;
            let mut filter: FWPM_FILTER0 = zeroed();
            match p.addr {
                IpAddr::V4(v) => {
                    range4.addr = v.into();
                    range4.mask = u32::MAX.checked_shl(32 - u32::from(p.len)).unwrap_or(0);
                    cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    cond.conditionValue.Anonymous.v4AddrMask = &mut range4;
                    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
                }
                IpAddr::V6(v) => {
                    range6.addr = v.octets();
                    range6.prefixLength = p.len;
                    cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    cond.conditionValue.Anonymous.v6AddrMask = &mut range6;
                    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
                }
            }
            if let Some(key) = key {
                filter.filterKey = key;
            }
            filter.displayData.name = name.as_mut_ptr();
            filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            filter.subLayerKey = sublayer;
            filter.numFilterConditions = 1;
            filter.filterCondition = &mut cond;
            filter.action.r#type = FWP_ACTION_PERMIT;
            let mut id = 0;
            check(FwpmFilterAdd0(self.0, &filter, zeroed(), &mut id))?;
            Ok(id)
        }
    }
}

/// Permits for chosen destinations. They vanish when this is dropped or the process dies.
pub struct Permits {
    engine: Engine,
    sublayer: GUID,
    filters: BTreeMap<Prefix, u64>,
}

// {5b0f7d3e-1c1a-4a37-9d6e-5f4a2b8c9e10} and neighbours: fixed, so a later run can find and delete them.
const DRIVER_BASELINE: GUID = GUID::from_u128(0x5b0f7d3e_1c1a_4a37_9d6e_5f4a2b8c9e10);
const DRIVER_DNS: GUID = GUID::from_u128(0x5b0f7d3e_1c1a_4a37_9d6e_5f4a2b8c9e11);
const APP_PERMIT4: GUID = GUID::from_u128(0x5b0f7d3e_1c1a_4a37_9d6e_5f4a2b8c9e12);
const APP_PERMIT6: GUID = GUID::from_u128(0x5b0f7d3e_1c1a_4a37_9d6e_5f4a2b8c9e13);
/// Our permit's own group: in the driver's group its own permit is judged first, and Tailscale ignores that one.
const APP_SUBLAYER: GUID = GUID::from_u128(0x5b0f7d3e_1c1a_4a37_9d6e_5f4a2b8c9e14);

/// The two rule groups, in the layout the driver's start call takes.
pub fn driver_sublayers() -> Vec<u8> {
    [DRIVER_BASELINE, DRIVER_DNS]
        .iter()
        .flat_map(|g| [&g.data1.to_le_bytes()[..], &g.data2.to_le_bytes(), &g.data3.to_le_bytes(), &g.data4].concat())
        .collect()
}

/// What per-program routing needs in the firewall: the driver's rule groups, and a permit for anything that
/// connects from the normal connection's own address (which is what the driver makes chosen programs do).
///
/// These outlive the process, until reboot: a crash must not cut the chosen programs off mid-game.
pub struct AppPermit(());

impl AppPermit {
    pub fn open(direct4: std::net::Ipv4Addr, direct6: std::net::Ipv6Addr) -> io::Result<Self> {
        let engine = Engine::open(false)?;
        // replace what an earlier run left
        unsafe {
            FwpmFilterDeleteByKey0(engine.0, &APP_PERMIT4);
            FwpmFilterDeleteByKey0(engine.0, &APP_PERMIT6);
        }
        engine.sublayer(APP_SUBLAYER, u16::MAX)?;
        engine.sublayer(DRIVER_BASELINE, u16::MAX - 1)?;
        engine.sublayer(DRIVER_DNS, u16::MAX - 2)?;
        for (key, ip) in [(APP_PERMIT4, IpAddr::V4(direct4)), (APP_PERMIT6, IpAddr::V6(direct6))] {
            if !ip.is_unspecified() {
                engine.permit(APP_SUBLAYER, FWPM_CONDITION_IP_LOCAL_ADDRESS, Prefix::host(ip), Some(key))?;
            }
        }
        Ok(AppPermit(()))
    }

    /// Deletes the permit and, once the driver has let go of them, the rule groups.
    pub fn remove() {
        let Ok(engine) = Engine::open(false) else { return };
        unsafe {
            FwpmFilterDeleteByKey0(engine.0, &APP_PERMIT4);
            FwpmFilterDeleteByKey0(engine.0, &APP_PERMIT6);
            FwpmSubLayerDeleteByKey0(engine.0, &APP_SUBLAYER);
            FwpmSubLayerDeleteByKey0(engine.0, &DRIVER_BASELINE);
            FwpmSubLayerDeleteByKey0(engine.0, &DRIVER_DNS);
        }
    }
}

fn check(code: u32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

impl Permits {
    pub fn open() -> io::Result<Self> {
        let engine = Engine::open(true)?;
        // One per process: the background process and the window's tests each hold their own.
        let sublayer = GUID::from_u128(0x6d1f0c2a_9b4e_4f7a_8c35_2e7d00000000 | u128::from(std::process::id()));
        // Must be the top priority. Tried on a real PC: 1 and 2048 both left Tailscale's block in force
        // (Windows had assigned it 11, and another driver's rules sat at 65098). The cost: no lower
        // rule, Windows Firewall's included, can block outbound traffic to what is permitted here.
        engine.sublayer(sublayer, u16::MAX)?;
        Ok(Permits { engine, sublayer, filters: BTreeMap::new() })
    }

    /// Makes the permitted destinations exactly `want`. Adds before removing.
    pub fn set(&mut self, want: &BTreeSet<Prefix>) -> io::Result<()> {
        for &p in want {
            if !self.filters.contains_key(&p) {
                let id = self.engine.permit(self.sublayer, FWPM_CONDITION_IP_REMOTE_ADDRESS, p, None)?;
                self.filters.insert(p, id);
            }
        }
        let stale: Vec<_> = self.filters.iter().filter(|(p, _)| !want.contains(p)).map(|(p, id)| (*p, *id)).collect();
        for (p, id) in stale {
            check(unsafe { FwpmFilterDeleteById0(self.engine.0, id) })?;
            self.filters.remove(&p);
        }
        Ok(())
    }
}
