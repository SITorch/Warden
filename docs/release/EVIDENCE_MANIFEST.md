# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-23T14:08:13Z`
- **Source Revision**: `9068737056b0df1359bcbeee859073595a72fff6`
- **Rust modules (`src/**/*.rs`)**: `100`
- **Qualification Notice**: Current artifact digest `9a08ad491601…` (`warden`) (full SHA-256: `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1916 | `30286df96db800a56f2e69abd98d837b553d93df1c82a10ae03fcacfc9137707` |
| `Cargo.lock` | 21755 | `473760504ad1b4ada5bf3e89042b5c0b3d4b181a1cdf0a9425f6a5a077b6077e` |
| `Makefile` | 11569 | `8dce6b6d39e3ed538fd85986207607e1667925b20dcb13c852b98c29cb142dbd` |
| `config/warden.toml` | 70428 | `1491ac239551868f57bcc4b37bec24e2c543b5000464122945dd255a97579eda` |
| `scripts/install_wizard.sh` | 18899 | `c56e13b86e27362c800eb3854ca6a3fff9bf565b5d0761218de6322a3c7973b4` |
| `scripts/warden-tracefs-grant.sh` | 6829 | `a98ffdadff0870ee2b9cf7ebfb82c3986c41fb7cf6c054150d5fcdde44e4f140` |
| `scripts/hardening/warden-os-hardening-profile.toml` | 1755 | `76f2b08331e417c8406723a846c1acae38b47fa360eac293cefa55e514aff1bb` |
| `scripts/hardening/verify_os_hardening.sh` | 6874 | `45485279b9691525331a79e7332656d24fee0e533d2326d19873720a07409290` |
| `systemd/warden.service` | 15143 | `ac2bd6ff3802afd34d068db78d6b63bde99c87277877f8cd84031f371e5b02d9` |
| `systemd/warden-tracefs.service` | 3573 | `1a082a0255e330a83e0b2f76eb53675edb2874e259ba39d0c2b8ec8ec6970452` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden-bpf.service` | 4732 | `f78c11d885614048f178f8ea840b6ec013a163ceb8fc384eeed982e0cc66b5ac` |
| `systemd/warden-priv.service` | 4318 | `fe43651e5312c385494dfc8597a32fb5e40047ce6de032ea63da3f8499281de9` |
| `systemd/warden.sysusers` | 459 | `062c020bb5477db3a1c5ecac59209249113acf64d89fd93e1dbe5ddc53534a60` |
| `systemd/warden-broker.conf.example` | 2342 | `ec5741cd504ea04a00f2ce53fd6782a078694d9d29b40c5c8499afaf1fb8cd8a` |
| `systemd/warden-priv.conf.example` | 2899 | `3900c07c99772081a52f8c7764f4718a5ab03551995411d5483e941f5137a661` |
| `systemd/warden-xdp.conf.example` | 770 | `2c88fbbb59fb053a7d1692e1aa36cb2c92c1b0e75599e9db9751423fd6809809` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 60766 | `76cc3183de92d11fd369728a509ce6c877a94e54d41f6e954c673fd2cfdd666d` |
| `bpf/warden.bpf.c` | 253221 | `7ee5d6af70aed04a04019da6b01e2d33ff2e2afdf88eac919d356e572370bee4` |
| `bpf/warden.bpf.o` | 2249120 | `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` |
| `bpf/.built-from` | 130 | `762e85eac822ed11301eca4f58ee693208d96d05a24d587189fb14208747c6c1` |
| `docs/release/warden_beta2.spdx.json` | 94091 | `2e909cd6a112af8745f4927ec0c885da18256635d9882d4730a8dd98f3e8958a` |
| `target/release/warden` | 11155672 | `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` |

## Userspace Source Modules (`src/**/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 13413 | `eb82ec2f00aa989d02ad45d0e0bc1b2a8c9edac7da047605afe07b166f593c5b` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 28365 | `1134faea23f8f477161780f4773819b1bce7d3ce0f716ff56e6a65fe39cd8d3c` |
| `src/binary_provenance.rs` | 108994 | `df471eb5f642d2da9efffbc240bb5df10d86ca0c480b745448cb8211401cd167` |
| `src/blind_spots.rs` | 86411 | `c33a0eaf0f611b6f5de606b26d2d458cc17e3ab700357983d13e035d5a3465e2` |
| `src/bridge.rs` | 120163 | `620761b0a438800945786eb585ce9650fe6da41e1f5b8c539f3ca0d3d53a7542` |
| `src/broker.rs` | 46708 | `cb1ce0e2388333b42159392971f6cf386793c94aed1a02c7e79adbda95c990b2` |
| `src/broker/metadata.rs` | 18186 | `ef36cfd785c5d6eb3a1ad7480c314b4be4ee39c95a3f4685a70c0f6bd96cd2be` |
| `src/broker/session.rs` | 20235 | `9196863cae27f1cd1ea6141e0def32f04014f55fe7cc1a6c9bfb200c0a99a5b3` |
| `src/broker/tests.rs` | 49289 | `f2f98c2b5bfa768f7f44fe2cb89f4545cce04567d71367e28d933bee6b43a9a8` |
| `src/btf_compat.rs` | 56794 | `7d0a1a01e1ba6d6801aba6c436bdf91bb38c81f492ca9dbc3a9936343a98a927` |
| `src/c2.rs` | 63487 | `dcccbabdf6eeeef9c954ccdc242a673256540f95e20ae4877df0e50326333428` |
| `src/cis_audit.rs` | 47062 | `bc39683038bd77684cfb38de8b384fb36456b2219d4063377489ecdab9cdd314` |
| `src/cloud_ai_defense.rs` | 23835 | `3d426568849b4afee7e06000105caba2b9a1cce43ce591751b91bcf0b06f3308` |
| `src/cloud_sync.rs` | 202854 | `f4506115107e0aaac74b62d1f473fb04b971d833ef98ced7fd739fa75da106ea` |
| `src/cloud_sync/tests.rs` | 70466 | `b39953bb4ff31aaac21f3b79bec4ca3e08bbda22bbcd3b2dfa49b9a532230510` |
| `src/config.rs` | 194575 | `9f03375f0a1205e0164a4fe2763e341847c62d14242bacfb1cda74c87b37f424` |
| `src/config/tests.rs` | 84618 | `2e2bf69e3221dc6dfbc8176dbe04aa8c1f5ddec4104ecce342ebf43a20816a8a` |
| `src/config_engine.rs` | 85203 | `4915b6204f12dcaa1da0df4e9560bb2eda3f0260c39e71916cc3e2ef1829cbef` |
| `src/containment.rs` | 48524 | `e98257ffcf7de6def28e928e576d81f6746a1f4687e58c558a249817728f0f44` |
| `src/coverage_upgrade.rs` | 40539 | `0abd840f49c10c6d91dc2fe360909e4da7590c158026b2969e05fc1d1d828911` |
| `src/crypto.rs` | 2098 | `1c38e8f5b124dc78dbaa0efad9f20f212a1320c2ab3472b68ec372fd125cd266` |
| `src/daemon.rs` | 326770 | `111e04cf5fa25e4cd9e77bce0f47b96031f1d6e142fca22b1dd0c63dde6a645b` |
| `src/deliver.rs` | 209507 | `d444aa117b69819abbfa6b0ed2f38c1e8539170e8bb2559fe4eb07b512186a45` |
| `src/detect.rs` | 179177 | `a340fd713c7ee1e1a71bd587097b4740abf4b976375a009cbb4ca05678962232` |
| `src/detect/access.rs` | 11720 | `02249599630aad2bf779daf912694185fedd914fcac85273fa4b0d2dfe6bcc43` |
| `src/detect/bpf.rs` | 21785 | `9b85b3c22926dc10e93dfbb83048ff9ccd4e4995f3d3c8cb5c78008c31e7b889` |
| `src/detect/connect.rs` | 27553 | `de5d755ebb8106a1ba2ed4764da8f2a7b3022344fbee30f7ea549dff43fcb182` |
| `src/detect/coverage.rs` | 31844 | `3e7958db07811cda4a17140b434e4d4be6fe11e5de2969a1d78560ed8bb4b0bd` |
| `src/detect/creds.rs` | 30865 | `5ff372a1f4e4c60718aef33501739212ab87078cce1402180d849a04a55cded6` |
| `src/detect/exec.rs` | 41049 | `0c8f2c524eaf9da0f95d89f37ee538ab1c930c13b868304950a3a1e7683aadd3` |
| `src/detect/file.rs` | 16309 | `fc10c7b5c56a715fab05c35239f666e92bd924405ef26ad18517aff8d54abee3` |
| `src/detect/mount.rs` | 25406 | `0083b8a290aaa45a2dc681c18ec5a22a0c49a5e46d18d9f4d22eb9402e95204f` |
| `src/detect/services.rs` | 12138 | `d3beb3ce61787cc5702cbed2094577aedc57a9c51f0ec58701e9e510b87f17ff` |
| `src/detect/tests.rs` | 213974 | `f00a0e99d819f0c4b461718c4ff5bcf10fcf57c118445c0e7fb423b5ac3ad9a8` |
| `src/doctor.rs` | 62565 | `de3fa443c457ce9abae9223e62ee51ebcd08a8676196b028c9f4eca5709fae27` |
| `src/dpi_meta.rs` | 73876 | `846432be37cb29e529e2983c4d4496e4ca97fa39d909a73bdd7c26a3d2c41428` |
| `src/egress.rs` | 107793 | `6b0c0be2cd62c59cd69168c3d338595f7e7aa6a5a5f05e8d10c179a19a2e9e20` |
| `src/enterprise_guard.rs` | 23685 | `9043a878a3d5253e642424a2bbf75c415029e75bd1a6f0186778337bbe6b6360` |
| `src/events.rs` | 163133 | `7875eea9b39c8e6dd8b90af837a626ea0528eb0bc56853ead60f87345362e531` |
| `src/explain.rs` | 111657 | `75920eb662fe5a1bd3d61321f1af35936287ae4d0118013f88ad51f518eac44b` |
| `src/fleet_context.rs` | 11236 | `96a14488a2a477ba95babd84bc64573168207ac76fbacb1d165a3ee5f974f4ec` |
| `src/guard.rs` | 62622 | `cbba8d5221298f4daa42e6180c19351bc3f52cd3af0a4d026c8f881ba4eb0530` |
| `src/health.rs` | 126101 | `d2216985ba1dbbf88392cdb4170db60c5074c8e15e35dd762c7748aa7c8590fb` |
| `src/heartbeat.rs` | 44211 | `e75e79d780859ec026684e2e72cfb992a85584f13903f417b32846ca37121887` |
| `src/hmac.rs` | 7877 | `8068fbe7df0a3b9a5390883f172f9393bc1eb0a4ad88dfd187b88a9f736c0941` |
| `src/incident.rs` | 16264 | `538496e5540fdf88a46e2a411eb8eaab264f02356033634751e066cc1d0f7705` |
| `src/inventory.rs` | 30257 | `b806d92c98cf731de8a0c5c73f6ddfe3f5c93c23030b83c084eaaadab9fcd769` |
| `src/ioc_engine.rs` | 34500 | `417515f8d2fd2449a674e5c615565debbff34afc6a4fe3b5e5812ec7b36fe568` |
| `src/kernel_integrity.rs` | 59829 | `797c3be465b1a5b48495af91091ca9e7a54bd7270cfce006d2bc6ab3354042bc` |
| `src/lib.rs` | 1863 | `f94087c09bd67bd7d1d7a3fe18857ea25ab4acce3ada8306787e7cb8264e0df5` |
| `src/lineage.rs` | 11974 | `8689e647667786be12d8f7e7e5fd45a111a3083e4904df1ec708414f70c77bbb` |
| `src/loader.rs` | 34555 | `9f0ec7b1391c6875886de0093ffc876a6da57f78a70a701ebba36eaf75327a2f` |
| `src/loader/attach.rs` | 69501 | `00b26517dfffb10ee961dcb32e1770953a05187ecbc7db228b3cedb18d92a513` |
| `src/loader/broker_attach.rs` | 14065 | `3a9944a22e640d8b4ed12edf93e7beefec76a1939b61dadc9fba73fd17eb6861` |
| `src/loader/broker_fds.rs` | 5594 | `3005c1fe507860ceaf8c0a33a4a56f0a3899bc42601d9de44fd2b26814f44e2f` |
| `src/loader/cgroup.rs` | 7402 | `37b84cb94d840eb95a8b0c2fefecfd3ba4bf88530ce418b3e00f86fc18ba2c07` |
| `src/loader/control.rs` | 36521 | `e469cf1c176eb0573eeaa5afa246306e5f240e899b59fbadba30b7c292d10bf7` |
| `src/loader/guard_sync.rs` | 23183 | `3376d867bff2d2161f76f87fb8d500a397994fa5a6df8794aa977040259252ad` |
| `src/loader/inspection.rs` | 37978 | `5d2a26a272e46633b9b3f0c2663197d37cfd8264b75858b5a5d928796beedbc1` |
| `src/loader/object.rs` | 1605 | `615509c14f54e1809313fbbe18b65e81eb6d72684172c6c37a86459b89f5cbc1` |
| `src/loader/perf_gate.rs` | 4554 | `59acc0ad11156bf1c38727f4788143f26cbd2149a333fd67d7eeef4effc5242c` |
| `src/loader/tests.rs` | 34335 | `574faef871d0f8b6917a95f6245bc76d6274e3ecb3c7a1920668e3155ff12376` |
| `src/main.rs` | 310 | `4254375c020fdaecd802b3b0426b2d476a438b57791a3ca2b04765f5a6521dac` |
| `src/main_tests.rs` | 35955 | `d15217dff362946a5923b72aa43cbc22962de4789decc1a2404308e3fb3a325c` |
| `src/net_canon.rs` | 2071 | `6a17d2affa1421e4ef04723e2efbe6d51e992003e8a57624db21c5c4f6b84902` |
| `src/net_defense.rs` | 17200 | `c729cebdb0a57997e9c43358c03b8bd4c76675c5b47f111a438e0aba1a194772` |
| `src/net_sketch.rs` | 10573 | `16332e077934d3f75f61ac2311641aab682dc0996804eee7a0bada877de6249d` |
| `src/net_snap.rs` | 99315 | `e34bac52c26114e5ba777b327a34cc7b8e0c7646b9b5c75fb5903088762a9f01` |
| `src/net_vol.rs` | 46044 | `bca8ba3ce288b42f7de25dd5ac667911353881435473a0768e48b95225614f19` |
| `src/network_intel.rs` | 61542 | `b205e61cb47388efcfccc3021f65a40e39cc118262bc42f1c9c9286d609227f2` |
| `src/os_hardening.rs` | 89942 | `88324f606541bc50d823c0888d1fcecc4cc675d7243a1f5c430e4ccc6792641a` |
| `src/persistence.rs` | 66905 | `a2815cf1874e73938ea68fe7138387fdf923dd7ef88a47cd6b5a02f7e1840a4e` |
| `src/policy.rs` | 14869 | `684091f6d437dab468512bfa7bbeec9974d8c9b5923b0b2f3e4cfaaffb9bc30d` |
| `src/priv_broker.rs` | 66497 | `e16cef4eec2ca904fdc89ca6b41726ad096b15e14bb804ac7e8cba936208c41d` |
| `src/priv_broker/tests.rs` | 30820 | `4434d046f27963c127f69fd666a8b0f740d643d825fbd645297cae8aa278ec5c` |
| `src/privilege.rs` | 23756 | `a099ed558a75ceb0c09ba2a35be5c9b68795b55e24f8d7869f2f3f71afb29ec4` |
| `src/proc_reader.rs` | 10854 | `c989cebb49ca41e4b57f160e8c90692530e7e5287c71da9d2188a31717f77d4d` |
| `src/process_identity.rs` | 39514 | `ecd040784a4bcd6538ac89aac43bc02d35e6cffcd0465d92aa2eb079fd5df75f` |
| `src/procscan.rs` | 81243 | `3b05421c5ed5aa74759b14243a40b210db54da2c798715c8306f1d60ea3e88f7` |
| `src/quarantine.rs` | 59427 | `81ff082bc54eac9c79515c29309aeec3503533cd6327773c13075defb2489834` |
| `src/ransomware_defense.rs` | 31461 | `8064a240797fd29d7627d1723349b54ff84f394ffaeb86e3d588d6a643038432` |
| `src/remote_control.rs` | 56794 | `9984df4bc8cb062245b74dde8a22fe57daa93ada35f6c3760365d3f8a9a2e238` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 86727 | `e909d89080300d1cec06270a470cdb20a29cab83cd34c48640926b106775ecbd` |
| `src/rootkit_defense.rs` | 17064 | `1e31948a6584b18fbf13c2300342fd5348ba3dc38c3763fb2a3f2c04dace6267` |
| `src/rule_engine.rs` | 16864 | `b98616b658f202ae96058aed385d3b6766deba36101ff1eb81c8c384c6c2ef60` |
| `src/safe_log.rs` | 20421 | `37b92281649241ac56a66df5fe1585a8ce75004a09c690ab5d7020d2509fd34f` |
| `src/secure_fs.rs` | 79790 | `70a5aab743481efc266b96c8eb74ac0cc06405175f2031cf738c439a25f4dee4` |
| `src/siem_export.rs` | 24979 | `1db4a21c6d578ba0674a94483f59f317c953b4d5c0061d712c17e3a8ac039da4` |
| `src/socket_coverage.rs` | 42323 | `a91d8482b82d6b943b8777275b65b64c4eb32044033f68b4a985b9930839d5dd` |
| `src/stage3_hardening.rs` | 44189 | `113fda3b3df8de080032e3ae0adbf2ad3d1e1d8b26e0a7ab589e71b5b7583468` |
| `src/systemd_notify.rs` | 3958 | `dfc42804952f2f6fd503e23c396835d74a8467a90c5f68e1f337c1b8225106c2` |
| `src/taint.rs` | 23112 | `05818440600d9a5d5778b6be130c3fa9e18ddae02507036d4113c40413b56851` |
| `src/telemetry.rs` | 56207 | `e2faed3ae5ab07fea27efdffab2fb290ede9b39d623a589e014dff40e51a224b` |
| `src/threat_intel.rs` | 35626 | `d320bbd0fff3b19ee7400ebca548d13c8dbef86c7c33b0c3a92ea1de4d3f40f1` |
| `src/tls.rs` | 12009 | `0422d113547171e821aab11e3320b09458e59b3a67db29d77eca1dc9fb7d3623` |
| `src/tls/tests.rs` | 21274 | `8f0f1e616aa7153026371fdefac7bd254de88d21ce519aef34f2260ef0aa07a2` |
| `src/wire_tap.rs` | 55873 | `1eb7c99b011c3dd8b11e6ada5621756d0684950dcda02a6f6be40cccf4f47c09` |
| `src/xdp.rs` | 74578 | `237b7b7dcabb3cfb8ea4d3b93c3b807a572713ebaf50fc713002073df36f3a18` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden
```
