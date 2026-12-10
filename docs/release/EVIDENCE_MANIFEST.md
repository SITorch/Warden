# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-09T12:15:52Z`
- **Source Revision**: `76d227f90b331f5ec3458052b25b0c03eb3e2e70`
- **Rust modules (`src/*.rs`)**: `59`
- **Qualification Notice**: The current artifact (`d2dde3fd…`) was requalified on 2026-12-09 on five kernels (Debian 12 6.1, Debian 13 6.12, Rocky Linux 9.9 5.14 with two `io_uring` SKIPs, Ubuntu 22.04 5.15, Ubuntu 26.04 7.0) with one portable artifact; see `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`. Historical FINAL-02 VM results apply only to the earlier FINAL-02 object and are not carried forward.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1554 | `9a051dae930f75cfa74f5e682d468ea5847b804da0c90a6cb0b66316aa2f924e` |
| `Cargo.lock` | 16687 | `9de497d26013fd2a279db31f1bc999626b034552cc1255561ae7bd7321ff3972` |
| `Makefile` | 10049 | `56924d54474c1f6128c02e57daf9e4b7119e1ceafd13276ccd226cfa5b95115a` |
| `systemd/warden.service` | 10815 | `f963730217e11aa1bf96b8c61f5e6eeda3f939879e02833cd09443c2ec4e0fe6` |
| `systemd/warden-xdp.conf.example` | 445 | `d06c2ab41a91b43b03f51e100d81026af9089b1399bc8a6e96c953d88f03fbd8` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 54702 | `36e8b4c23e97768579b5d05fb5819bdacdd25d117b6224e6efc6e99dc22a7c6b` |
| `bpf/warden.bpf.c` | 146136 | `e8ee8ecdb3711752f9b9a6f4ee41c7dd5fe35fd6c167abd3a5844f34706e0889` |
| `bpf/warden.bpf.o` | 1575416 | `1f6fc86834875152e8c2790b1dd9efc9dfbfdd3e356b79b73e40ea0f3f4a93b0` |
| `bpf/.built-from` | 130 | `baf36a21243a163b763b7cb325b9e8a19cb4e02fc55a6efc67f26eaedebbf12a` |
| `docs/release/warden_beta2.spdx.json` | 68588 | `7e5c953ab0eeca058412d593634449b5c6792e8260c8e051cf8eee9c76326087` |
| `target/release/warden` | 7715776 | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` |

## Userspace Source Modules (`src/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 11359 | `a1a3c6c74298e0dfd13784e6bd3125cae002cb059d4bdd1f2d1e53cb77fdcf25` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 13685 | `7832a521f4c96ecd698f4fd33fa26746b4f71419f1fbf2456864ff26f9d8ba83` |
| `src/binary_provenance.rs` | 78399 | `51cfe7923c1457720e9ec40835e3cff43808257bfa2357942da904042dae7066` |
| `src/blind_spots.rs` | 76361 | `761de97bd02d59ad3f4cd5ac26246e5411fbc99a4c57233b951e9b22b9e90373` |
| `src/bridge.rs` | 104197 | `ab7bb9b496de55c30c3dce22a4f82b8b79a3978d9e0f19e518b1b04b40c9b476` |
| `src/btf_compat.rs` | 41716 | `c26098ca6cffd0ff1770680c39db099e27a8449a58a04564b287dbd180c5df33` |
| `src/c2.rs` | 53798 | `c4c484de927cf8e10649ae0441652796907bcea8858387a39209742f062d7715` |
| `src/cloud_ai_defense.rs` | 20054 | `ececa626eeac465bb41fda6cbf974b89af8c1761f83ddc6bd9c6e78dda00481a` |
| `src/cloud_sync.rs` | 145638 | `3f80989c17e6b3e61f3f26c6ec0cb03af372158654e5763ef0878e2225fc7c7b` |
| `src/config.rs` | 269189 | `f9a2b3a6b4cc7a464dbfb64148e951c8f5da287fe374a5a2794c23de03128abb` |
| `src/config_engine.rs` | 74572 | `cb778f0e637ddc29dfaaff95ed6343005115ebfb80bf67a12c3a2d9720a7ab2b` |
| `src/coverage_upgrade.rs` | 33879 | `005970137ec192cdabe32238a60070c75040a25a7aef3dbd9c5f28e77afb6e50` |
| `src/deliver.rs` | 184090 | `3845f1c20ab4693a0db61126c84c44d7cb6f0e925de66ec278f58a15395e85e4` |
| `src/detect.rs` | 500483 | `c1b8998b88f7470cd4688a732d323f0e5c351410d7383c1edf259367b445fcf9` |
| `src/doctor.rs` | 54619 | `5519e04f236c643aa0c3b4e6a3db66b2f863d32f7a78d84bfa52dc7864a0ad96` |
| `src/dpi_meta.rs` | 55831 | `c28d045830eb24f834f5cdaf7c7f6f11fd2834c2ec0b6eb0aa1b7ce507baf50a` |
| `src/egress.rs` | 88818 | `90c47d3d7e56e8fa55397521cd2de5cac451805b26aa917aaf770ca1a8ee4169` |
| `src/enterprise_guard.rs` | 16528 | `4de2ec447a96d31bbcc1ff3734678a14e57965048de2fcf884760c18fef13a48` |
| `src/events.rs` | 140158 | `75bba70a014c09b2c5bc6ee10897567beefc604750a7c2f7957f79a7d1479e4e` |
| `src/explain.rs` | 110889 | `ea64630f3f88d993188f1a1c3ab7c06fbcc71aa76c2bc57f2121ceebff13d63d` |
| `src/fleet_context.rs` | 10082 | `7cf952b4cc2d33e00ae28903da35df9f87c7d256972ce63e9c3f955ec055a1bf` |
| `src/guard.rs` | 25529 | `20f83f6447548c2b7601e7bf58cf17d12cc6d24ec5ec2f54dfcaef14d44ebcea` |
| `src/health.rs` | 123735 | `e4bc66c93c7e661480bf8312564780eb4ed48053bc43dc625241b015708e4468` |
| `src/heartbeat.rs` | 39006 | `c52313918e4df6de6a925427bb5c2b1ff1159dd1b2750066fff8ebbc9689ec5c` |
| `src/hmac.rs` | 13201 | `574605f442ff9f1cfba6062a77768b748b8e0016806136d3872bb9187cb0baa6` |
| `src/incident.rs` | 13718 | `127864d2158fb1f2f7218b151a359f116e7cab6fab3caf0dca2720fd3213d7c7` |
| `src/ioc_engine.rs` | 22254 | `b3cbbe2082479181f77ad36a8d8766de937928fec66adf3200efe6be50e7fe38` |
| `src/kernel_integrity.rs` | 47377 | `b2f9e5c797a5f6d964c7fecde35adc49f8e7ea72d5acda541cf7107a9b48516c` |
| `src/lib.rs` | 1610 | `8655fefc2b3bfd3fb7dff3811b5ff5a83f917785c29a074d4e25f67a9c2e8038` |
| `src/lineage.rs` | 10227 | `c6ecae7d16bd510466d6d44214ab8b42642c5314a14c4d8d82a594d72c0336b0` |
| `src/loader.rs` | 178979 | `937347ffbf3b92d717a3059ee449c3f6b98c9a3efa10a0947b8dc5170497e82f` |
| `src/main.rs` | 236271 | `8db5b5f23618d6b5c19b51e2278c3073bed9e2201171780b52b804ce65376bd9` |
| `src/net_defense.rs` | 16764 | `80f3265ea0a69e290a09da24a2d827df025c4a698d72ea440305c237835c1628` |
| `src/net_sketch.rs` | 8994 | `976a6effe90bbe71277991ac8156ce4928db73c7bd63fc0e682d23d36e8cd79e` |
| `src/net_snap.rs` | 97042 | `eb5f7a7bddd6b61ad9d84dbc3a22f474e396119f3bed2c0620a4e9794f3ba846` |
| `src/net_vol.rs` | 46047 | `4dab2d8ba13d958b7f86c89d02637b3c8ecb885a6308517b3728e545fa8088bc` |
| `src/network_intel.rs` | 58931 | `b923c118fa750206d84d1f20f618865cd1c24e7c6dc45018006786896f2cc908` |
| `src/persistence.rs` | 57844 | `04c7d08a4e045b0f61695751c7c803cb008107d049b5491ca218b1faa65a07bf` |
| `src/policy.rs` | 14845 | `a621122f54e645d7127e4ccee72e4f7b07fc00299ddbe201fcc4f9cea6de0605` |
| `src/process_identity.rs` | 30241 | `a26824d258e01ef51e7c58dd3a99ae9b0f7baf2baa93118e8ae8fe8d42d42f91` |
| `src/procscan.rs` | 68455 | `608590ab91949137a0192294edf07dc7b2bec7a077ff8ef6c3cb7c6f56c1aa0f` |
| `src/quarantine.rs` | 26684 | `87d68106b4db39ff8a41024150627f815306b906075e70ea1da90c3547e72129` |
| `src/ransomware_defense.rs` | 27822 | `037c181216e2c3a98deb76d1520a852302a7899c173a9ce11d4a83ff559620a3` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 65961 | `45d9feed10935609e3101b418793cfaf6f8f6d60d61d5244883852500121aaf3` |
| `src/rootkit_defense.rs` | 12635 | `03fb766c95114e6446ec34e021b7ce56bf523bcc02bf138730c3870803984a28` |
| `src/rule_engine.rs` | 15377 | `5fcedd01d7b957e7a15fc20bf20e0738be995ce942301cd704f3a85af794b652` |
| `src/safe_log.rs` | 14665 | `f00aa35f9399df2f49531bf651b5af8b43db5823d39d31d94c437d36cab5023b` |
| `src/secure_fs.rs` | 57496 | `e37189f10d2dfd5f4cc3a9f9631139c41d753856cfcd1d4091825792c123a36e` |
| `src/siem_export.rs` | 16705 | `7dcde3e6160056d80c35ba3845142919ba18f1b03a2ac4a0b56867cc0ff4e7bb` |
| `src/socket_coverage.rs` | 34296 | `b523955283486be51cfb5b9da326bbf475745b2e2b03077c2edf65493369f6b2` |
| `src/stage3_hardening.rs` | 34735 | `9136cf591068138ac44537b284b09ef0d7f1fe20aee234c84c91d775d816cad8` |
| `src/taint.rs` | 17853 | `844d29b8c0cc2e791178bbcf0fc63086aa2ae79c3f1cf32702103d99cfd21e33` |
| `src/telemetry.rs` | 54121 | `9218c8f122814b294a6ba9e0d914fa1649fd45c24e4415ce0a0264e691b82317` |
| `src/threat_intel.rs` | 33721 | `88aaa68e3f2097b593e98528edd5ab377f8644a2f32e15db757e3e593cb1b745` |
| `src/tls.rs` | 43774 | `346f27c8c6fe236529b17a3d546ff15434dba7bb6279d899afc07d729c0c5b45` |
| `src/wire_tap.rs` | 29541 | `0b5065d854ecae410e2360133d9d044897fb49cfcc82aa2f576cc2d480d3b30b` |
| `src/xdp.rs` | 39143 | `5d3834df12f9c4d49809d3b1aa9b0f414312bc229d3dd3d32b17d183e2ef94e3` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden
```
