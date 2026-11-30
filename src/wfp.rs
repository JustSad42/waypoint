//! Lets chosen destinations past Tailscale's exit-node kill switch.
use crate::rules::Prefix;
use std::collections::{BTreeMap, BTreeSet};
use std::{io, mem::zeroed, net::IpAddr, ptr::null};
use windows_sys::core::GUID;
use windows_sys::Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*};

/// Open engine session. Dynamic: Windows drops every filter when it closes or the process dies.
pub struct Permits {
    engine: HANDLE,
    sublayer: GUID,
    filters: BTreeMap<Prefix, u64>,
}

// The engine handle may be used from any thread; callers serialise access.
unsafe impl Send for Permits {}

impl Drop for Permits {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.engine) };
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
        let mut name = crate::system::wide("Waypoint");
        // One per process: the background process and the window's tests each hold their own.
        let sublayer = GUID::from_u128(0x6d1f0c2a_9b4e_4f7a_8c35_2e7d00000000 | u128::from(std::process::id()));
        unsafe {
            let mut session: FWPM_SESSION0 = zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut engine: HANDLE = zeroed();
            // 10 = RPC_C_AUTHN_WINNT
            check(FwpmEngineOpen0(null(), 10, null(), &session, &mut engine))?;
            let this = Permits { engine, sublayer, filters: BTreeMap::new() };
            let mut layer: FWPM_SUBLAYER0 = zeroed();
            layer.subLayerKey = sublayer;
            layer.displayData.name = name.as_mut_ptr();
            // Must be the top priority. Tried on a real PC: 1 and 2048 both left Tailscale's block in force
            // (Windows had assigned it 11, and another driver's rules sat at 65098). The cost: no lower
            // rule, Windows Firewall's included, can block outbound traffic to what is permitted here.
            layer.weight = u16::MAX;
            // A second session of this process finds the layer already there (FWP_E_ALREADY_EXISTS).
            match FwpmSubLayerAdd0(engine, &layer, zeroed()) {
                0x8032_0009 => {}
                code => check(code)?,
            }
            Ok(this)
        }
    }

    /// Makes the permitted destinations exactly `want`. Adds before removing.
    pub fn set(&mut self, want: &BTreeSet<Prefix>) -> io::Result<()> {
        for &p in want {
            if !self.filters.contains_key(&p) {
                let id = self.add(p)?;
                self.filters.insert(p, id);
            }
        }
        let stale: Vec<_> = self.filters.iter().filter(|(p, _)| !want.contains(p)).map(|(p, id)| (*p, *id)).collect();
        for (p, id) in stale {
            check(unsafe { FwpmFilterDeleteById0(self.engine, id) })?;
            self.filters.remove(&p);
        }
        Ok(())
    }

    /// Hard permit for outbound connections only: inbound stays under the normal firewall.
    fn add(&self, p: Prefix) -> io::Result<u64> {
        let mut name = crate::system::wide("Waypoint direct");
        unsafe {
            // Both live until the filter is added.
            let mut range4: FWP_V4_ADDR_AND_MASK = zeroed();
            let mut range6: FWP_V6_ADDR_AND_MASK = zeroed();
            let mut cond: FWPM_FILTER_CONDITION0 = zeroed();
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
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
            filter.displayData.name = name.as_mut_ptr();
            filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            filter.subLayerKey = self.sublayer;
            filter.numFilterConditions = 1;
            filter.filterCondition = &mut cond;
            filter.action.r#type = FWP_ACTION_PERMIT;
            let mut id = 0;
            check(FwpmFilterAdd0(self.engine, &filter, zeroed(), &mut id))?;
            Ok(id)
        }
    }
}
