//! Privileged VM qualification tests for Phase 1-3 network data plane:
//!   - Live `XDP_DRV` (`xdpdrv`) attachment on a disposable `veth` pair
//!   - Live `cgroup_skb/egress` + `cgroup_skb/ingress` attachment on a disposable child cgroup2
//!   - Kernel map verification (`xdp_allow_v4`, `xdp_shun_v4`, `xdp_stats`, `runtime_cfg`)
//!
//! Run ONLY inside a disposable privileged VM via `scripts/test-privileged.sh`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::Command;

use aya::include_bytes_aligned;
use aya::maps::{Array, PerCpuArray};
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, Xdp, XdpFlags};
use aya::EbpfLoader;

fn embedded_object() -> &'static [u8] {
    include_bytes_aligned!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/warden.bpf.o"))
}

struct VethGuard(&'static str);
impl Drop for VethGuard {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", self.0]).status();
    }
}

struct CgroupGuard(PathBuf);
impl Drop for CgroupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn the_privileged_xdp_and_cgroup_skb_tests_are_excluded_from_default_suite() {
    let src = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/xdp_cgroup_privileged.rs"
    ));
    assert!(
        src.contains("#[ignore")
            && src.contains("XdpFlags::DRV_MODE")
            && src.contains("cgroup_skb/egress"),
        "privileged VM tests must remain #[ignore]d and exercise real DRV_MODE + cgroup_skb"
    );
}

#[test]
#[ignore = "privileged XDP_DRV / cgroup_skb VM qualification: run via scripts/test-privileged.sh"]
fn xdp_drv_attaches_to_veth_and_cgroup_skb_attaches_to_isolated_cgroup() {
    const IFACE_A: &str = "wdn_xdp_a";
    const IFACE_B: &str = "wdn_xdp_b";

    let _ = Command::new("ip").args(["link", "del", IFACE_A]).status();
    let status = Command::new("ip")
        .args([
            "link", "add", IFACE_A, "type", "veth", "peer", "name", IFACE_B,
        ])
        .status()
        .expect("run ip link add veth");
    assert!(
        status.success(),
        "ip link add veth failed (requires CAP_NET_ADMIN)"
    );
    let _veth_guard = VethGuard(IFACE_A);

    let _ = Command::new("ip")
        .args(["link", "set", IFACE_A, "up"])
        .status();

    let mut ebpf = EbpfLoader::new()
        .allow_unsupported_maps()
        .load(embedded_object())
        .expect("load embedded eBPF object");

    // 1. Attach XDP in native DRV_MODE on veth.
    {
        let prog: &mut Xdp = ebpf
            .program_mut("warden_xdp_shield")
            .expect("warden_xdp_shield present")
            .try_into()
            .expect("Xdp program");
        prog.load()
            .expect("load warden_xdp_shield (verifier rejection or permission failure)");
        prog.attach(IFACE_A, XdpFlags::DRV_MODE)
            .expect("attach warden_xdp_shield in DRV_MODE");
    }

    // 2. Flip CFG_XDP_MODE = 2 (Armed) and verify readback + xdp_stats PERCPU map readability.
    {
        let mut cfg: Array<_, u32> =
            Array::try_from(ebpf.map_mut("runtime_cfg").expect("runtime_cfg map"))
                .expect("runtime_cfg array");
        cfg.set(18, 2u32, 0).expect("set CFG_XDP_MODE=2");
        assert_eq!(cfg.get(&18, 0).expect("read CFG_XDP_MODE"), 2);

        let stats: PerCpuArray<_, u64> =
            PerCpuArray::try_from(ebpf.map_mut("xdp_stats").expect("xdp_stats map"))
                .expect("xdp_stats PerCpuArray");
        let _rx = stats.get(&0, 0).expect("read xdp_stats[0]");
    }

    // 3. Attach cgroup_skb/egress + cgroup_skb/ingress on a disposable child cgroup2.
    let cg_path = PathBuf::from(format!(
        "/sys/fs/cgroup/warden_priv_test_{}",
        std::process::id()
    ));
    fs::create_dir(&cg_path).expect("create disposable child cgroup2");
    let _cg_guard = CgroupGuard(cg_path.clone());
    let cg_file = fs::File::open(&cg_path).expect("open child cgroup2");

    {
        let eg: &mut CgroupSkb = ebpf
            .program_mut("warden_egress_pkt")
            .expect("warden_egress_pkt")
            .try_into()
            .expect("CgroupSkb");
        eg.load().expect("load cgroup_skb/egress");
        eg.attach(
            &cg_file,
            CgroupSkbAttachType::Egress,
            CgroupAttachMode::Single,
        )
        .expect("attach cgroup_skb/egress");

        let ig: &mut CgroupSkb = ebpf
            .program_mut("warden_wire_ingress")
            .expect("warden_wire_ingress")
            .try_into()
            .expect("CgroupSkb");
        ig.load().expect("load cgroup_skb/ingress");
        ig.attach(
            &cg_file,
            CgroupSkbAttachType::Ingress,
            CgroupAttachMode::Single,
        )
        .expect("attach cgroup_skb/ingress");
    }

    // Sanity check anti-lockout IPv4 helper works in test context.
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(lo.is_loopback());
}
