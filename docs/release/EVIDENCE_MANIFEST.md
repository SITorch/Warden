# Warden Build & Integrity Evidence Manifest

- **Generated (UTC)**: `2026-12-02T17:09:19Z`
- **Rust modules (`src/*.rs`)**: `49`

## Core Build & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1408 | `01edf193e1b852ebedaabe833ddd4c2f6b326c52b623e03970c45d916ffa785c` |
| `Cargo.lock` | 16682 | `509d60d0d324a152ea174ed68da2bf79dca2dd8716266bc46d8d692946f51a8f` |
| `Makefile` | 9408 | `436f05b755558904f81643adbb5d9e2aefc65afe53e1e189d01b0eea3108481f` |
| `bpf/warden.h` | 45515 | `94878ed80444fc2e81b103513055c0a94f0483ec61e57e91150653cb834dc1ad` |
| `bpf/warden.bpf.c` | 104881 | `f1519c49690c23a50adb5f005787728bee0cf5a738d9c1e7b0c6ddc6c92db4b3` |
| `bpf/warden.bpf.o` | 1272024 | `43940bc967b6f621d8746faf526ce02c385e07cfefc6c605ad161bbc68f300ba` |
| `bpf/.built-from` | 130 | `c65bb2efb919e8a62cb4a4b60ae8efba0725b42a35fc19e9a75cee40c8218d1c` |

## Userspace Source Modules (`src/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 10380 | `e97d4adf52b4b10b2ee8dfc16cf96034b9d285c8f42c52a0c1f8ca216bb06371` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 7225 | `e7765fc083f85d1cd8f242765c39bfdd3845c74b21b57b03c04295d8062fb153` |
| `src/binary_provenance.rs` | 75419 | `242f438cb4537aa869dbcbb69e1996a64a8d3e70b24d5a7b39accb1874c2d17e` |
| `src/bridge.rs` | 99653 | `f57b7158feb600bd8338dd181f670ad640c762c5b880205c252c8118d1757e32` |
| `src/btf_compat.rs` | 30939 | `23367501ae18f685477f9c75b7219231129fb54a433b82c4f6074390098152e8` |
| `src/c2.rs` | 53291 | `3845b664f21c8586773a7aea1361f16a7855c914b17e603afb607783b5b56a37` |
| `src/cloud_ai_defense.rs` | 10907 | `942fd1ba2fc52316c53c6178dac18aa8925a06f6b4d38c7020f0c543cae5c872` |
| `src/config.rs` | 242729 | `3c0ec5ea3a30d0a9a98e889a84e44357f3974646ff8f4222e3b72b425ade54cd` |
| `src/config_engine.rs` | 72394 | `83f6aec4a9b970680afb897437497a511877ac4095b936b6c122e2fe3e77fa12` |
| `src/deliver.rs` | 183010 | `b0546e8f6fded5f9a2281c3468e96a6257cb27f3258512bafd98bdca97cff3f5` |
| `src/detect.rs` | 438679 | `a1fd4f2faa6c9d0e773dfc08713e1cbf5d03b78d22733eb381a14549a7415c32` |
| `src/doctor.rs` | 52087 | `224466fabc5f21ec2d6132b2f880aa888c68ce7a55a3c9d89b2793e321aeca4a` |
| `src/dpi_meta.rs` | 52193 | `83a701142003178667213271a22a225e6e23a6c0cab44dbc64f05dd19033cc73` |
| `src/egress.rs` | 66305 | `1b20181f8cf8eb22d139a3a2a06e8eaaf6a4302332b60f4e19a1cc03abf5c55e` |
| `src/enterprise_guard.rs` | 14349 | `c7d85c7870ef99ee903866c5e7747805648b3ce264e62b752ccfd1e471586f95` |
| `src/events.rs` | 139007 | `fbd2ad2e56a4b1c733f388d743c8d738b611f7c7143e5a1bf7efe931fbfdd30e` |
| `src/explain.rs` | 110602 | `8bed680262d6741be650ddd60a63c7c9e9f1f19e0160f12427b04a914ef815c2` |
| `src/fleet_context.rs` | 9855 | `34b14a2bc1c82cd879e3fa1305461715a355346b451c8b8a8cd20c4a73d393c6` |
| `src/guard.rs` | 15458 | `5049393d084db28eb7bdf32bea2eaab33750fbad043807e7a7a8ee508b53d5e9` |
| `src/health.rs` | 121021 | `dfaea0de60d45d4c67a70ccfaf6935528c28f7acdfacf1a8cd5c581bb42f78a2` |
| `src/heartbeat.rs` | 36828 | `f046713795d1ff080513c7fec6fd2fd9a2f41e3a25c2f58e91e799628aacafe0` |
| `src/hmac.rs` | 13132 | `f19eef239372206774a4d68344c62c354d86c2510f6b53c352877b3b6a4b7d73` |
| `src/incident.rs` | 11779 | `3953cdd5790777eadb535f68034472025d37ad95e2dab4f40fda03c1b6045410` |
| `src/ioc_engine.rs` | 19422 | `c885457660c55ff71335b65ab526b0f899be3dfbf78c8e6f4a95db9cf8289034` |
| `src/kernel_integrity.rs` | 32078 | `a86b593949c354e2921ebe3dd7b11926789f79e927a52ef912ec7dc281413f87` |
| `src/lineage.rs` | 10091 | `92b5e0a9bdcbb7cb64a28ea418a3369c150d4f3e6b397d848e79013515d606be` |
| `src/loader.rs` | 149548 | `ff417b352a1bb14f2a52b25ef75b9fda72bba17fbe8c3dbac7592e5231cbdb0b` |
| `src/main.rs` | 184686 | `a71815ad542dc59b78e27ac77f83eccaf5994a06be63217fcc22661f9275fb69` |
| `src/net_defense.rs` | 15569 | `644690ec6db4f240df62bd3f071ccc5894fd8b03ac95d725e141143c50f5b859` |
| `src/net_snap.rs` | 96938 | `fd09c4e0505f20eadccbd6484f130959d6c001c4d49ba512fd015e25a9e679a2` |
| `src/net_vol.rs` | 45977 | `a800297b82c045f27bb5ca008d216c8ac3344e18a1abb6aefadda26f38972eea` |
| `src/network_intel.rs` | 58931 | `b923c118fa750206d84d1f20f618865cd1c24e7c6dc45018006786896f2cc908` |
| `src/persistence.rs` | 57844 | `04c7d08a4e045b0f61695751c7c803cb008107d049b5491ca218b1faa65a07bf` |
| `src/policy.rs` | 13900 | `d0bd0b1d4cefef015ed8686804c9fdd26554831b97fd2ed1a312f3badab38b0a` |
| `src/process_identity.rs` | 30105 | `07a3f221ffe62e000215df0442de10930ba21e9d0aa2254db1f8f81e03f4d5a1` |
| `src/procscan.rs` | 67747 | `b4151a06eb00f1c7d28272c29edd5d4dc6afb5b02e92c0401d76f2e040993567` |
| `src/quarantine.rs` | 16051 | `4f009eae14ae40edc6631bf6531c47edf8e2ceda7b98037d2eb9dfd4a348edca` |
| `src/ransomware_defense.rs` | 27697 | `4b0b3eda03fbcc24d74ca6edeac433938d4c6c493d24cf9af041c0d7231acd02` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 64047 | `adf58a59cc4923583cf28f2b1ddae1866dd0d1e8a7fb3c285d9845c7b9faf089` |
| `src/rootkit_defense.rs` | 10862 | `61f6083e4ef229db195fdbf8367e3478917edccf875b83f1a64eec47dcc2c2e7` |
| `src/rule_engine.rs` | 13525 | `2ba2d2540ab5fe003272b882e4f809354fefec41e7b94c34a483ee997979fbac` |
| `src/safe_log.rs` | 13251 | `21ff97f8d8da45a66456c5d26aa41bafa65c17c214d58789bffa2a430a2ee63a` |
| `src/secure_fs.rs` | 57158 | `11a5b976faa4dd87839f0a51e2a75027c637427ccbdbabe4aa48d0833a9f9bc9` |
| `src/siem_export.rs` | 13376 | `cd4b76347fdbb76a4e79a0f5e6425cc5e05fb5998ad4f378d72eaa0f45c5943f` |
| `src/telemetry.rs` | 53963 | `a4ccacbc6e585fa13eb02225d928bf2c67a92ac819d613502939a4ba85810ddf` |
| `src/threat_intel.rs` | 32222 | `4b760602c196fb45b0fd65249247f2828d96dc2a5e0687b105bf247efd63d028` |
| `src/tls.rs` | 39332 | `fa8c7fc7fb87a114fa972dedc76a82daa96e82877bb39bf8c95b0746e3f74989` |

## Verification Commands

```bash
make bpf
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
cargo build --release --offline --locked
```
