# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-19T10:09:40Z`
- **Source Revision**: `57e234da94e2a6aaaecde5d0da9bf92674745ecb`
- **Rust modules (`src/*.rs`)**: `65`
- **Qualification Notice**: Current artifact digest `99fcaf4e7faf…` (`warden`) (full SHA-256: `99fcaf4e7faf0ff2c644bd9a3959f5987c9b4370ba5c6109619996d722f6ecac`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1577 | `6e4667a9d53e752d6f762aeb39a368bbe2a60ada19b87c68da0e8469cb0c285b` |
| `Cargo.lock` | 16687 | `7daae23f5fda5fe095adffc3a5995bfe9734f103f4f28b614b73720f2d8c28ed` |
| `Makefile` | 11560 | `db719dcf1552bf5670bda150c00541766b010079b0987cfc52b99a1128b0259b` |
| `config/warden.toml` | 69851 | `992f50fdffcc1f1f6eee0cb0431da7e14a2fb00dc2ba3f05f1a16a9ffb47d497` |
| `scripts/install_wizard.sh` | 15896 | `fe9d5f3ac1881f70ce972db3cdd5b791dd8f9283be8e0e279cfbc97a7f1222ce` |
| `scripts/warden-tracefs-grant.sh` | 6829 | `a98ffdadff0870ee2b9cf7ebfb82c3986c41fb7cf6c054150d5fcdde44e4f140` |
| `scripts/hardening/warden-os-hardening-profile.toml` | 1204 | `9cd4a6d3769b9e5ae528bc102ab89664449b0bd7078c13c541d6cee658fa7726` |
| `scripts/hardening/verify_os_hardening.sh` | 4580 | `6d4478d81c05cb4eb3960cd96ed9eb61fd9253ee6c3e2078e54031ed0548744e` |
| `systemd/warden.service` | 13658 | `49006daeccf4d82c966bac446a2d966e24e4339f0d720afae9ee98dd23898377` |
| `systemd/warden-tracefs.service` | 3573 | `1a082a0255e330a83e0b2f76eb53675edb2874e259ba39d0c2b8ec8ec6970452` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden.sysusers` | 152 | `ae37605e32ea37d1f935e5df76c3ff80839007a9b58a6252699cacd5fa386579` |
| `systemd/warden-xdp.conf.example` | 770 | `2c88fbbb59fb053a7d1692e1aa36cb2c92c1b0e75599e9db9751423fd6809809` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 60570 | `219b2be9df0dd63264c7599b6f60492d67651cd02f899f09dcc15958302ba386` |
| `bpf/warden.bpf.c` | 219459 | `f7d89c86ae741b4b0c630f401a57b49d094be78578a52819779865c80919b775` |
| `bpf/warden.bpf.o` | 2317440 | `9dab3b20a605d8785c75f2121dc957cbfed2be7867936d02088d084699d2db4d` |
| `bpf/.built-from` | 130 | `8fec1fa67ede8ca300e8150020d3e16ac6503f9920acb58da5336f375b844b61` |
| `docs/release/warden_beta2.spdx.json` | 69953 | `04c03cd6793a8d1d9c642e7a2d8989ed733c67a7813701a060572dfc7aee11d5` |
| `target/release/warden` | 9780744 | `99fcaf4e7faf0ff2c644bd9a3959f5987c9b4370ba5c6109619996d722f6ecac` |

## Userspace Source Modules (`src/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 13413 | `eb82ec2f00aa989d02ad45d0e0bc1b2a8c9edac7da047605afe07b166f593c5b` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 28365 | `1134faea23f8f477161780f4773819b1bce7d3ce0f716ff56e6a65fe39cd8d3c` |
| `src/binary_provenance.rs` | 108994 | `df471eb5f642d2da9efffbc240bb5df10d86ca0c480b745448cb8211401cd167` |
| `src/blind_spots.rs` | 86411 | `c33a0eaf0f611b6f5de606b26d2d458cc17e3ab700357983d13e035d5a3465e2` |
| `src/bridge.rs` | 120182 | `34518bdf783474a22278271e325f98dfc671ea1998ab9cead65b3925e10ef4fc` |
| `src/btf_compat.rs` | 41716 | `c26098ca6cffd0ff1770680c39db099e27a8449a58a04564b287dbd180c5df33` |
| `src/c2.rs` | 63487 | `dcccbabdf6eeeef9c954ccdc242a673256540f95e20ae4877df0e50326333428` |
| `src/cis_audit.rs` | 44426 | `c477400ae033bfc9a627768cb055416b84734917a7941a60d47f8be0749b710b` |
| `src/cloud_ai_defense.rs` | 23835 | `3d426568849b4afee7e06000105caba2b9a1cce43ce591751b91bcf0b06f3308` |
| `src/cloud_sync.rs` | 267848 | `8f17142a3a39ef1aa917523b01f2b95372cc2f08565914b565b2308025b4f7f6` |
| `src/config.rs` | 286217 | `5f4d763a71e36b72e2a68b243696b411cd32c5cf1235dd2135d83e81f957f596` |
| `src/config_engine.rs` | 83153 | `502b59d95b48eb9b132fcf20b05215e32394a3fb66c6c95a9ec12d0a999c9bb9` |
| `src/containment.rs` | 46102 | `0083563855bbe9c12e9adbb06869dbcb4b63393adc6f0c5134dc9ce392aa1623` |
| `src/coverage_upgrade.rs` | 40539 | `0abd840f49c10c6d91dc2fe360909e4da7590c158026b2969e05fc1d1d828911` |
| `src/deliver.rs` | 209507 | `d444aa117b69819abbfa6b0ed2f38c1e8539170e8bb2559fe4eb07b512186a45` |
| `src/detect.rs` | 628757 | `c1e676b3915282d6e8477582269ef7c578b549be7f64ad01b0e5c29990548ad1` |
| `src/doctor.rs` | 62267 | `4aa6e8279c5c0c50c9dc4944ed084469bd123f094915aeff4c584fbba026b6e2` |
| `src/dpi_meta.rs` | 71790 | `e90653213bfdecf43a98ca0121253171815ad217e209d120ba6ab4b76d2876c9` |
| `src/egress.rs` | 107793 | `6b0c0be2cd62c59cd69168c3d338595f7e7aa6a5a5f05e8d10c179a19a2e9e20` |
| `src/enterprise_guard.rs` | 23685 | `9043a878a3d5253e642424a2bbf75c415029e75bd1a6f0186778337bbe6b6360` |
| `src/events.rs` | 162579 | `1c8b3c442c814fc8fb2398c6330e907c11e79962d3b3214450cd526df5bfeb11` |
| `src/explain.rs` | 111657 | `75920eb662fe5a1bd3d61321f1af35936287ae4d0118013f88ad51f518eac44b` |
| `src/fleet_context.rs` | 11236 | `96a14488a2a477ba95babd84bc64573168207ac76fbacb1d165a3ee5f974f4ec` |
| `src/guard.rs` | 48343 | `859095520efd6201dc144d82bab4bf1c032c89fd5c226b3dbf322e7c6f4b329a` |
| `src/health.rs` | 126101 | `d2216985ba1dbbf88392cdb4170db60c5074c8e15e35dd762c7748aa7c8590fb` |
| `src/heartbeat.rs` | 44211 | `e75e79d780859ec026684e2e72cfb992a85584f13903f417b32846ca37121887` |
| `src/hmac.rs` | 14477 | `ca64b8a77e10442be96f4853186fee4ea55da3385e4345da5d6a453095bf0127` |
| `src/incident.rs` | 16264 | `538496e5540fdf88a46e2a411eb8eaab264f02356033634751e066cc1d0f7705` |
| `src/inventory.rs` | 30257 | `b806d92c98cf731de8a0c5c73f6ddfe3f5c93c23030b83c084eaaadab9fcd769` |
| `src/ioc_engine.rs` | 34500 | `417515f8d2fd2449a674e5c615565debbff34afc6a4fe3b5e5812ec7b36fe568` |
| `src/kernel_integrity.rs` | 57749 | `a677c1bf069d3a4ce701695a37b30f36a8307f8b201d9e81cb06512fc81682bc` |
| `src/lib.rs` | 1734 | `192b307b9c2de6478515649f91a707b293f44520f9f1fff6ee827198468f5cef` |
| `src/lineage.rs` | 11974 | `8689e647667786be12d8f7e7e5fd45a111a3083e4904df1ec708414f70c77bbb` |
| `src/loader.rs` | 235356 | `9303ad6f9d9c0d628cd004cbabb9e169bf34d5e5c89ae9d0cd1536d3874cc027` |
| `src/main.rs` | 322615 | `057e79055fb2345527509a74081fa5eac68a9827c1cb20c6fcb3776b1ef1d42a` |
| `src/net_canon.rs` | 2071 | `6a17d2affa1421e4ef04723e2efbe6d51e992003e8a57624db21c5c4f6b84902` |
| `src/net_defense.rs` | 17200 | `c729cebdb0a57997e9c43358c03b8bd4c76675c5b47f111a438e0aba1a194772` |
| `src/net_sketch.rs` | 10573 | `16332e077934d3f75f61ac2311641aab682dc0996804eee7a0bada877de6249d` |
| `src/net_snap.rs` | 99315 | `e34bac52c26114e5ba777b327a34cc7b8e0c7646b9b5c75fb5903088762a9f01` |
| `src/net_vol.rs` | 46044 | `bca8ba3ce288b42f7de25dd5ac667911353881435473a0768e48b95225614f19` |
| `src/network_intel.rs` | 59492 | `7ad8f901b9b424c197659a53c3374be1ede9bb1c16044e2691c4a738177a51b4` |
| `src/os_hardening.rs` | 53955 | `359c9f53c41a17a7ef02cbd949cea79f09cc461a072e5c0627ec8d57558a2c15` |
| `src/persistence.rs` | 66905 | `a2815cf1874e73938ea68fe7138387fdf923dd7ef88a47cd6b5a02f7e1840a4e` |
| `src/policy.rs` | 14869 | `684091f6d437dab468512bfa7bbeec9974d8c9b5923b0b2f3e4cfaaffb9bc30d` |
| `src/process_identity.rs` | 39514 | `ecd040784a4bcd6538ac89aac43bc02d35e6cffcd0465d92aa2eb079fd5df75f` |
| `src/procscan.rs` | 71884 | `c2ec433b812b4496ebe8b5a9380526cd35bc64271828de250f699b9b8d27567e` |
| `src/quarantine.rs` | 56424 | `1e5dd53860816ec04020ff81ac7447847366a92c66ee220a3c8cc7ace5504f62` |
| `src/ransomware_defense.rs` | 31461 | `8064a240797fd29d7627d1723349b54ff84f394ffaeb86e3d588d6a643038432` |
| `src/remote_control.rs` | 42953 | `46da2a85ed67c87a839e9aa1a7c6b8e40fcef541507dd4e9adedc65f246de9a6` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 77323 | `822bd543eac7dbe4e555a1e40595fa99f81c894f18c6d4c98f390774e3b572e2` |
| `src/rootkit_defense.rs` | 17064 | `1e31948a6584b18fbf13c2300342fd5348ba3dc38c3763fb2a3f2c04dace6267` |
| `src/rule_engine.rs` | 16864 | `b98616b658f202ae96058aed385d3b6766deba36101ff1eb81c8c384c6c2ef60` |
| `src/safe_log.rs` | 20421 | `37b92281649241ac56a66df5fe1585a8ce75004a09c690ab5d7020d2509fd34f` |
| `src/secure_fs.rs` | 79790 | `70a5aab743481efc266b96c8eb74ac0cc06405175f2031cf738c439a25f4dee4` |
| `src/siem_export.rs` | 24979 | `1db4a21c6d578ba0674a94483f59f317c953b4d5c0061d712c17e3a8ac039da4` |
| `src/socket_coverage.rs` | 42323 | `a91d8482b82d6b943b8777275b65b64c4eb32044033f68b4a985b9930839d5dd` |
| `src/stage3_hardening.rs` | 44189 | `113fda3b3df8de080032e3ae0adbf2ad3d1e1d8b26e0a7ab589e71b5b7583468` |
| `src/taint.rs` | 23112 | `05818440600d9a5d5778b6be130c3fa9e18ddae02507036d4113c40413b56851` |
| `src/telemetry.rs` | 54127 | `c0eabe03a2485c4d0bfcdedd050ee436f9b6d5e2ab6b3eb0ec18c7fd54fc39ed` |
| `src/threat_intel.rs` | 35626 | `d320bbd0fff3b19ee7400ebca548d13c8dbef86c7c33b0c3a92ea1de4d3f40f1` |
| `src/tls.rs` | 54337 | `6b705ff4a429b4a520138f6cd77d93cb542c0413761afb2968240028495dd29f` |
| `src/wire_tap.rs` | 55873 | `1eb7c99b011c3dd8b11e6ada5621756d0684950dcda02a6f6be40cccf4f47c09` |
| `src/xdp.rs` | 73496 | `ba3e43f56c3696d15c63c4b953decb045711a58114e91116277bcac3505d224f` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden
```
