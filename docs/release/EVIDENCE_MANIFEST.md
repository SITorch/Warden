# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-16T08:43:10Z`
- **Source Revision**: `9cc5e1c72cd2802a2646f091105b0d481777837d`
- **Rust modules (`src/*.rs`)**: `63`
- **Qualification Notice**: Current artifact digest `80828fb07778…` (`warden`) (full SHA-256: `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1554 | `ac58055bf0f28c00904c4091d78d247849adadbfdfd867745ac7fda43a2aa958` |
| `Cargo.lock` | 16687 | `ecf34585a5f04c9650b77dbb79b7f73e027bcc9fac2be50ec3276cce97fdadd1` |
| `Makefile` | 11564 | `44bb59d33ab2e5777dff558cefccb010a459fbe8fdc3e02407f33af699235d29` |
| `config/warden.toml` | 69072 | `d34c0d9b3163505c9294d3379161cf9b36c0003fdd63871e0f3944b774583ef2` |
| `scripts/install_wizard.sh` | 15896 | `fe9d5f3ac1881f70ce972db3cdd5b791dd8f9283be8e0e279cfbc97a7f1222ce` |
| `scripts/warden-tracefs-grant.sh` | 6829 | `a98ffdadff0870ee2b9cf7ebfb82c3986c41fb7cf6c054150d5fcdde44e4f140` |
| `systemd/warden.service` | 13115 | `53a334840fe2ed71607a41d6bdc74656ab04d0bf16d58f85d3c9f04a2bd3440b` |
| `systemd/warden-tracefs.service` | 3573 | `1a082a0255e330a83e0b2f76eb53675edb2874e259ba39d0c2b8ec8ec6970452` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden.sysusers` | 152 | `ae37605e32ea37d1f935e5df76c3ff80839007a9b58a6252699cacd5fa386579` |
| `systemd/warden-xdp.conf.example` | 693 | `835e76c4f02cf20fc8063e0d12fb0d316d3127d4232f4304d2b6422363f7d4ba` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 57805 | `7bc930d92bed44b14cf50bf4da7e4f27fac7d7378c89333f977711771828f398` |
| `bpf/warden.bpf.c` | 180512 | `a1e8391cf1c11069c1d1200f1ef20a455050329e64ee554577f2dc5a58afd8b2` |
| `bpf/warden.bpf.o` | 1744440 | `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` |
| `bpf/.built-from` | 130 | `1793c34e2d4c0aeda822a6710b70be3deb605bba4d97a27e03a5acf27b3f0503` |
| `docs/release/warden_beta2.spdx.json` | 70027 | `8b6e3b6f07c77d7cf64e0cdc0e740f0d9591498a0cb03c6ad6076b0513d58790` |
| `target/release/warden` | 8731536 | `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b` |

## Userspace Source Modules (`src/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 13113 | `19800fdd0e4520bd321706bb709c40aedffb04c9991f4aa856917e8a560b996e` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 27966 | `4a25992d24a8213d492941f564875a4bc92310cebc5499b31a13dae897813dd1` |
| `src/binary_provenance.rs` | 107736 | `6ac385fb1ecf3605c23fcc4ca382aa3f251664ca64eb96a13a7171bece5ff944` |
| `src/blind_spots.rs` | 83674 | `853025ec18436f36cdc8b7bc63f7a5576cc273e41fa27d35f51d20fa638ee00a` |
| `src/bridge.rs` | 119285 | `d7086820a06a4a82946fccf01ae7f3495f291b3c0cc4662d976ec1dcd3c65663` |
| `src/btf_compat.rs` | 41716 | `c26098ca6cffd0ff1770680c39db099e27a8449a58a04564b287dbd180c5df33` |
| `src/c2.rs` | 59361 | `467e25ef5721a39313e2058bc22d763599638344b51c662302b3b7258a187e9e` |
| `src/cis_audit.rs` | 27716 | `33d6598c5209d4ecca5f65ae85eaf0a4d8f509a09047c97ab580f1ea3b4f29f7` |
| `src/cloud_ai_defense.rs` | 22360 | `dc9d6fd02f9c6d9be4fed48368b76102c3d058fade96808a47e624cfa756d68b` |
| `src/cloud_sync.rs` | 254998 | `3859a2bac348bf2bc2e5539be8e65c3aa3b8817b0a4ae19d3046fe9155aee80c` |
| `src/config.rs` | 279685 | `ed16abc21c4f6938a423cc53045e974fedea3a1f1a8d4237a8f4131ffd150dfc` |
| `src/config_engine.rs` | 78847 | `0e22bec7422aa329895469f1ed9489ad136c4de46f794eeac6376743597db3ad` |
| `src/containment.rs` | 30330 | `1ae669233d6bd6c0168b35cae3ee19a9f4242d9f2b14a65bdda1482a63311e08` |
| `src/coverage_upgrade.rs` | 38596 | `75160a1baa47c1d92714a9ea191498ea8d0fc2798f4401678d0916b12f03021d` |
| `src/deliver.rs` | 200311 | `400d3953d332195dde2ffed4257246de61c61fd1bd5a527d8f21ff4814ccc55e` |
| `src/detect.rs` | 573236 | `d2341f4b0619cfed0d589b9d3138f5ee585681f20f291b268821961c7e0571e0` |
| `src/doctor.rs` | 56956 | `196e10667c8c769637514a4619775af33c3f6c6b9f287a8a131ec7a60cd750e3` |
| `src/dpi_meta.rs` | 63039 | `fe2a142cee016b3345097545548d3cb8cdcf1e80b5ddfaa506568cd89264adc6` |
| `src/egress.rs` | 103470 | `a79c52f1d2edfc55aace42cd43863942dcf1d87c2fd8bc4ad1b233c7a408096e` |
| `src/enterprise_guard.rs` | 20896 | `44cf735b0894074535c084e3a03490261f42c3941e5ede8f97327dc871dd3bcd` |
| `src/events.rs` | 157253 | `40bbd4cd9aeb8de9d0575d5c749cd5050a7aaf7afa8e99aa0346dc27c79da76e` |
| `src/explain.rs` | 111007 | `ada6713981dcc36b21503c9bfcb169d798ebb0c2613590a927242ff2eafe938b` |
| `src/fleet_context.rs` | 11236 | `96a14488a2a477ba95babd84bc64573168207ac76fbacb1d165a3ee5f974f4ec` |
| `src/guard.rs` | 33618 | `7f22597556f800f4daaba8d26dac29af102d183576b5744f6c730df22176cab0` |
| `src/health.rs` | 126101 | `d2216985ba1dbbf88392cdb4170db60c5074c8e15e35dd762c7748aa7c8590fb` |
| `src/heartbeat.rs` | 42871 | `3c7496d690851979a37a40ed6c0c9bce24e4467d145817aac26a62595cb7dd93` |
| `src/hmac.rs` | 14477 | `ca64b8a77e10442be96f4853186fee4ea55da3385e4345da5d6a453095bf0127` |
| `src/incident.rs` | 14977 | `36f361df0e56c6fd7c75e3798d76d552933d4441e57a85a07ce6e18204196f5a` |
| `src/inventory.rs` | 29002 | `d663bc0235b40137fab57ec30f2149b0e9ed3e6999e0d0d611f3e0f7a44fdecb` |
| `src/ioc_engine.rs` | 30310 | `cafacfdfba08b43b4bb1c1f10f5e6ee6718b093938b8944011cbdb25c6a0c7c0` |
| `src/kernel_integrity.rs` | 53166 | `f7e4a67afeea9f0a91e82ba921272a33c0b7847651b5a39de8527e1b06ff28bb` |
| `src/lib.rs` | 1693 | `94c9b648e7c8e97df1f891da964efa49b368256212570728c515bc218063a6d8` |
| `src/lineage.rs` | 10795 | `99f49d8a71d1ed7ed7416580bae8cc678776936e0edbb696a1c46694b8418db8` |
| `src/loader.rs` | 197387 | `9523da26461c5666f36f47588396412abf383990941b9e3a510f8b68a2574701` |
| `src/main.rs` | 290452 | `7b97467fd8417051147d7e330912b3fbe31c3b39867c4f00784fbf73b2f27d09` |
| `src/net_defense.rs` | 17287 | `d4a9d4e455a036c930aa39a2cf72eccee71d5ed3aa7e8c541a00415773f13133` |
| `src/net_sketch.rs` | 10573 | `16332e077934d3f75f61ac2311641aab682dc0996804eee7a0bada877de6249d` |
| `src/net_snap.rs` | 99285 | `8f2ee06dc4eab32646b4ce351401b9c5abf7641157f86b3adbbf6a08e80c562f` |
| `src/net_vol.rs` | 46044 | `61a4b6a98743e7b8d90aaffafdae5e87117ab51b673407dee8916ebc4430bbd2` |
| `src/network_intel.rs` | 59321 | `f609558bb1b251fa49b65c5822d9ec82be81222923e90133b44e80a6cb96f030` |
| `src/persistence.rs` | 62569 | `86c5e851f752a253600bf8a5fa6750263b46f33bfbd1555e05228a592a492ce8` |
| `src/policy.rs` | 14845 | `a621122f54e645d7127e4ccee72e4f7b07fc00299ddbe201fcc4f9cea6de0605` |
| `src/process_identity.rs` | 33239 | `52e556a608bd428cc84e5f054fbc23c3441f7aed0b77bd18778c73ca8df50b84` |
| `src/procscan.rs` | 71534 | `ad0a6b89f4cb774b653b486e31295505e35422a178a7e5bfd1f32c2ad35591af` |
| `src/quarantine.rs` | 48845 | `c4dbf8ec45bf045073dd13a2b91e23a4e8aba175f7146fd095fadee68ab730f4` |
| `src/ransomware_defense.rs` | 30992 | `8eda0903a2f6b46d8154e2bff74e7f1b05546485df3e48ef8f674be541961b29` |
| `src/remote_control.rs` | 24103 | `feb79be5ffc1f3ec6c8f30e22149d135826803323eca0b4ef43802ddf1bc07d6` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 76223 | `08c7c148367df55f0f1eac394bbb277decb8812d585ab9beee5698175d8bcdac` |
| `src/rootkit_defense.rs` | 16812 | `a189d597c8acd69d27250592226eb5df9ce2e5084152bd1d311004edbfd1e940` |
| `src/rule_engine.rs` | 16864 | `b98616b658f202ae96058aed385d3b6766deba36101ff1eb81c8c384c6c2ef60` |
| `src/safe_log.rs` | 18082 | `85f1bde71d1789cf3adad3d9c85bed89262b5009df1c4124ed2a8633d0c2c5ca` |
| `src/secure_fs.rs` | 77286 | `ea9a5c485e73edbbec92536ca9d07d13cbd4f7b687af1833bd0ad9efec780e80` |
| `src/siem_export.rs` | 22607 | `d214cd9b9e13affd54526e37256b10ebd5987f2bfdf1415032239ee43cb467e8` |
| `src/socket_coverage.rs` | 40055 | `605e524263c79588b553e4a712fa1fddf5db6345ba9b0bc8b08316306a97dcf6` |
| `src/stage3_hardening.rs` | 41467 | `612f254b6a3241a0dc4682088ea99737ea024af1775f8ff38c6d780111ee61d9` |
| `src/taint.rs` | 19921 | `2f00a113c3be14228e6a364a778f29c5d43b38ba051012125417a7689b7a0051` |
| `src/telemetry.rs` | 54127 | `c0eabe03a2485c4d0bfcdedd050ee436f9b6d5e2ab6b3eb0ec18c7fd54fc39ed` |
| `src/threat_intel.rs` | 35553 | `f9a794362bc85d8bfa6cbaa6cdf722a4374d6414312a56f5b02edfefc9ec08be` |
| `src/tls.rs` | 54337 | `6b705ff4a429b4a520138f6cd77d93cb542c0413761afb2968240028495dd29f` |
| `src/wire_tap.rs` | 40411 | `e3b94b50fe21017901d87d601cc265454795f51d66168fc0a320072a5c36165e` |
| `src/xdp.rs` | 57647 | `b8a6a1cceb184e5cd8ede623dd75e5ee0ef71e9b2dc90404a5de851f0eb089b0` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden
```
