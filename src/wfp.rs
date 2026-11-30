//! Lets chosen destinations past Tailscale's exit-node kill switch.
use crate::rules::Prefix;
use std::{collections::BTreeMap, io, mem::zeroed, ptr::null};
use windows_sys::core::GUID;
use windows_sys::Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*};

const SUBLAYER: GUID = GUID::from_u128(0x6d1f0c2a_9b4e_4f7a_8c35_2e7d51a9b044);

/// Open engine session. Dynamic: Windows drops every filter when it closes or the process dies.
pub struct Permits {
    engine: HANDLE,
    filters: BTreeMap<Prefix, u64>,
}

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
        unsafe {
            let mut session: FWPM_SESSION0 = zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut engine: HANDLE = zeroed();
            // 10 = RPC_C_AUTHN_WINNT
            check(FwpmEngineOpen0(null(), 10, null(), &session, &mut engine))?;
            let this = Permits { engine, filters: BTreeMap::new() };
            let mut sublayer: FWPM_SUBLAYER0 = zeroed();
            sublayer.subLayerKey = SUBLAYER;
            sublayer.displayData.name = name.as_mut_ptr();
            // Must be the top priority. Tried on a real PC: 1 and 2048 both left Tailscale's block in force
            // (Windows had assigned it 11, and another driver's rules sat at 65098). The cost: no lower
            // rule, Windows Firewall's included, can block outbound traffic to what is permitted here.
            sublayer.weight = u16::MAX;
            check(FwpmSubLayerAdd0(engine, &sublayer, zeroed()))?;
            Ok(this)
        }
    }

    /// Makes the permitted destinations exactly `want`. Adds before removing.
    pub fn set(&mut self, want: &std::collections::BTreeSet<Prefix>) -> io::Result<()> {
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
            let mut range = FWP_V4_ADDR_AND_MASK { addr: p.addr, mask: p.mask() };
            let mut cond: FWPM_FILTER_CONDITION0 = zeroed();
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
            cond.conditionValue.Anonymous.v4AddrMask = &mut range;
            let mut filter: FWPM_FILTER0 = zeroed();
            filter.displayData.name = name.as_mut_ptr();
            filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            filter.subLayerKey = SUBLAYER;
            filter.numFilterConditions = 1;
            filter.filterCondition = &mut cond;
            filter.action.r#type = FWP_ACTION_PERMIT;
            let mut id = 0;
            check(FwpmFilterAdd0(self.engine, &filter, zeroed(), &mut id))?;
            Ok(id)
        }
    }
}
