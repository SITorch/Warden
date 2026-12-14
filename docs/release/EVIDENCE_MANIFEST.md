# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-13T23:16:15Z`
- **Source Revision**: `dd41a0107b91c601d27d628ab1a2667ec4affb30`
- **Rust modules (`src/*.rs`)**: `59`
- **Qualification Notice**: Current artifact digest `579f44366ddf…` (`warden`) (full SHA-256: `579f44366ddf1d7a6b0fd5cbe7d23f605a37fd33b681794a5f48297351edf688`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1554 | `14d1f274df2c094d9d136f1004bb742799f99f5c97eb71ea351d5a00f6c4c32d` |
| `Cargo.lock` | 16687 | `b717435cf3dafac97fc7bd1179da635484c6ce8f7f533cb54405e81bbfebc64d` |
| `Makefile` | 10815 | `72f80578134f903e1280494b8b3ee8fefa99482b8613fd45328bcf452fb8b360` |
| `config/warden.toml` | 69072 | `65f680062b5fad8e083a8cbd494cebe248ef36a70095db5cc51b4558a7012e88` |
| `scripts/install_wizard.sh` | 13922 | `017944240ad7c63bc84a83ec4f3728b48ff002c4b43add89b257b450c8bbff64` |
| `systemd/warden.service` | 11359 | `637f1f11fb8923991b65d5675f38d4acbd7488c0da892f41b638a46756d517c0` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden.sysusers` | 152 | `ae37605e32ea37d1f935e5df76c3ff80839007a9b58a6252699cacd5fa386579` |
| `systemd/warden-xdp.conf.example` | 693 | `835e76c4f02cf20fc8063e0d12fb0d316d3127d4232f4304d2b6422363f7d4ba` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 57805 | `7bc930d92bed44b14cf50bf4da7e4f27fac7d7378c89333f977711771828f398` |
| `bpf/warden.bpf.c` | 180753 | `0212105b17a3e9771585deec74fed98b64769fd24611e1dc7835828944d3be0b` |
| `bpf/warden.bpf.o` | 1741312 | `59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3` |
| `bpf/.built-from` | 130 | `6516bc862f57d4f12a7acc33ea7f7304eae896155d031374194f3070bca8dfdd` |
| `docs/release/warden_beta2.spdx.json` | 69696 | `93050aae6a52a0e652f5afb44a66fefc35a3a14c8e2b6fd36e39b6eaef8d56e8` |
| `target/release/warden` | 8428600 | `579f44366ddf1d7a6b0fd5cbe7d23f605a37fd33b681794a5f48297351edf688` |

## Userspace Source Modules (`src/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 13113 | `19800fdd0e4520bd321706bb709c40aedffb04c9991f4aa856917e8a560b996e` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 27966 | `4a25992d24a8213d492941f564875a4bc92310cebc5499b31a13dae897813dd1` |
| `src/binary_provenance.rs` | 106436 | `c16557c1b00aad5206d7853a569e9db121101996d3ac51ef97b100c1794ebf80` |
| `src/blind_spots.rs` | 83674 | `853025ec18436f36cdc8b7bc63f7a5576cc273e41fa27d35f51d20fa638ee00a` |
| `src/bridge.rs` | 119285 | `d7086820a06a4a82946fccf01ae7f3495f291b3c0cc4662d976ec1dcd3c65663` |
| `src/btf_compat.rs` | 41716 | `c26098ca6cffd0ff1770680c39db099e27a8449a58a04564b287dbd180c5df33` |
| `src/c2.rs` | 59361 | `467e25ef5721a39313e2058bc22d763599638344b51c662302b3b7258a187e9e` |
| `src/cloud_ai_defense.rs` | 22360 | `dc9d6fd02f9c6d9be4fed48368b76102c3d058fade96808a47e624cfa756d68b` |
| `src/cloud_sync.rs` | 216954 | `440e60e58dcd7fc7d53626c574491009ebd1b43475c39da6ecffdd53264ed20a` |
| `src/config.rs` | 278280 | `0ceb0709101c60b4b1fc77efe758203dfa091640db71725776fc73ef4646637a` |
| `src/config_engine.rs` | 78849 | `dbfcbdb22ede0d92a059fc9ecf19ff50c2f40a67777ac12f4c49fff490100c1a` |
| `src/coverage_upgrade.rs` | 38596 | `75160a1baa47c1d92714a9ea191498ea8d0fc2798f4401678d0916b12f03021d` |
| `src/deliver.rs` | 200311 | `400d3953d332195dde2ffed4257246de61c61fd1bd5a527d8f21ff4814ccc55e` |
| `src/detect.rs` | 573104 | `f12fa44f3b2e6c965d1bf95d5beb44c20125049f8abd5fb4c0cecfc326aa8615` |
| `src/doctor.rs` | 56956 | `196e10667c8c769637514a4619775af33c3f6c6b9f287a8a131ec7a60cd750e3` |
| `src/dpi_meta.rs` | 63039 | `fe2a142cee016b3345097545548d3cb8cdcf1e80b5ddfaa506568cd89264adc6` |
| `src/egress.rs` | 103470 | `a79c52f1d2edfc55aace42cd43863942dcf1d87c2fd8bc4ad1b233c7a408096e` |
| `src/enterprise_guard.rs` | 20896 | `44cf735b0894074535c084e3a03490261f42c3941e5ede8f97327dc871dd3bcd` |
| `src/events.rs` | 149191 | `b6511c5f80114eb588eecef628905ccb3460cfc07fa8afd1be5eeb4d1de9e82f` |
| `src/explain.rs` | 111007 | `ada6713981dcc36b21503c9bfcb169d798ebb0c2613590a927242ff2eafe938b` |
| `src/fleet_context.rs` | 11236 | `96a14488a2a477ba95babd84bc64573168207ac76fbacb1d165a3ee5f974f4ec` |
| `src/guard.rs` | 33618 | `7f22597556f800f4daaba8d26dac29af102d183576b5744f6c730df22176cab0` |
| `src/health.rs` | 126101 | `d2216985ba1dbbf88392cdb4170db60c5074c8e15e35dd762c7748aa7c8590fb` |
| `src/heartbeat.rs` | 42871 | `3c7496d690851979a37a40ed6c0c9bce24e4467d145817aac26a62595cb7dd93` |
| `src/hmac.rs` | 14077 | `ddfc7e9da6568b576b99fbdce83b142f42f684bf65bf8f5bb59f35148383ff95` |
| `src/incident.rs` | 14977 | `36f361df0e56c6fd7c75e3798d76d552933d4441e57a85a07ce6e18204196f5a` |
| `src/ioc_engine.rs` | 30310 | `cafacfdfba08b43b4bb1c1f10f5e6ee6718b093938b8944011cbdb25c6a0c7c0` |
| `src/kernel_integrity.rs` | 53166 | `f7e4a67afeea9f0a91e82ba921272a33c0b7847651b5a39de8527e1b06ff28bb` |
| `src/lib.rs` | 1610 | `8655fefc2b3bfd3fb7dff3811b5ff5a83f917785c29a074d4e25f67a9c2e8038` |
| `src/lineage.rs` | 10795 | `99f49d8a71d1ed7ed7416580bae8cc678776936e0edbb696a1c46694b8418db8` |
| `src/loader.rs` | 192145 | `096a2d7dccbf210a85bae832d3b5f5ef3d3e2fbf40ec4d067900a60e505bb14a` |
| `src/main.rs` | 266608 | `8213b86b41b645f27989eeac837061985a0bef502ab25ddc300995c65910d816` |
| `src/net_defense.rs` | 17287 | `d4a9d4e455a036c930aa39a2cf72eccee71d5ed3aa7e8c541a00415773f13133` |
| `src/net_sketch.rs` | 10573 | `16332e077934d3f75f61ac2311641aab682dc0996804eee7a0bada877de6249d` |
| `src/net_snap.rs` | 99285 | `8f2ee06dc4eab32646b4ce351401b9c5abf7641157f86b3adbbf6a08e80c562f` |
| `src/net_vol.rs` | 46043 | `db6f32653f9b717ebc3a06789855b99c8d15ab68ba7cf5788d480f5f3aa5e805` |
| `src/network_intel.rs` | 59321 | `f609558bb1b251fa49b65c5822d9ec82be81222923e90133b44e80a6cb96f030` |
| `src/persistence.rs` | 62569 | `86c5e851f752a253600bf8a5fa6750263b46f33bfbd1555e05228a592a492ce8` |
| `src/policy.rs` | 14845 | `a621122f54e645d7127e4ccee72e4f7b07fc00299ddbe201fcc4f9cea6de0605` |
| `src/process_identity.rs` | 33239 | `52e556a608bd428cc84e5f054fbc23c3441f7aed0b77bd18778c73ca8df50b84` |
| `src/procscan.rs` | 71534 | `ad0a6b89f4cb774b653b486e31295505e35422a178a7e5bfd1f32c2ad35591af` |
| `src/quarantine.rs` | 48845 | `c4dbf8ec45bf045073dd13a2b91e23a4e8aba175f7146fd095fadee68ab730f4` |
| `src/ransomware_defense.rs` | 30992 | `8eda0903a2f6b46d8154e2bff74e7f1b05546485df3e48ef8f674be541961b29` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 67139 | `0a846d9e5b94009db3dcf5935538a8a43c64e55efee8b219bc3634a147b393b5` |
| `src/rootkit_defense.rs` | 16812 | `a189d597c8acd69d27250592226eb5df9ce2e5084152bd1d311004edbfd1e940` |
| `src/rule_engine.rs` | 16864 | `b98616b658f202ae96058aed385d3b6766deba36101ff1eb81c8c384c6c2ef60` |
| `src/safe_log.rs` | 18082 | `85f1bde71d1789cf3adad3d9c85bed89262b5009df1c4124ed2a8633d0c2c5ca` |
| `src/secure_fs.rs` | 69423 | `88ededa523fed7b509310d2dd0fccc9720219cc8648c7d4d264df31510d529eb` |
| `src/siem_export.rs` | 22607 | `d214cd9b9e13affd54526e37256b10ebd5987f2bfdf1415032239ee43cb467e8` |
| `src/socket_coverage.rs` | 40055 | `605e524263c79588b553e4a712fa1fddf5db6345ba9b0bc8b08316306a97dcf6` |
| `src/stage3_hardening.rs` | 41467 | `612f254b6a3241a0dc4682088ea99737ea024af1775f8ff38c6d780111ee61d9` |
| `src/taint.rs` | 19921 | `2f00a113c3be14228e6a364a778f29c5d43b38ba051012125417a7689b7a0051` |
| `src/telemetry.rs` | 54127 | `c0eabe03a2485c4d0bfcdedd050ee436f9b6d5e2ab6b3eb0ec18c7fd54fc39ed` |
| `src/threat_intel.rs` | 35553 | `f9a794362bc85d8bfa6cbaa6cdf722a4374d6414312a56f5b02edfefc9ec08be` |
| `src/tls.rs` | 54082 | `bd94e7b9848b825924be005a7fb3736c49b74034ebeb00ea352e291891a452ba` |
| `src/wire_tap.rs` | 40411 | `e3b94b50fe21017901d87d601cc265454795f51d66168fc0a320072a5c36165e` |
| `src/xdp.rs` | 53025 | `2f90250a33619cb285052bb66839182ce9b40ad9b01be7b33858b5bb4aa0b6b2` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden
```
