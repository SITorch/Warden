# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-26T04:54:55Z`
- **Source Revision**: `58d2667d2eb28046e35f6f507cb5989461976e92`
- **Rust modules (`src/**/*.rs`)**: `101`
- **Qualification Notice**: Current artifact digest `01e9799bd1fd…` (`warden`) (full SHA-256: `01e9799bd1fd277e1465a3c4bac21aa18ce447b19af579564675df56ce11269a`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1916 | `75a538d0175ff1dc9d8a5ac094a7b1c0f7ab78ab6c9945bbe00c1d92393dc142` |
| `Cargo.lock` | 21755 | `054f245cb4dc840c3c38da2ffc5d134d361aa6f79c6fdfaca94312be2ea762f1` |
| `Makefile` | 12058 | `daa74c26718b5350c956329e4eb4823758856a0b50da74b43535a5599d4ce944` |
| `config/warden.toml` | 70428 | `1491ac239551868f57bcc4b37bec24e2c543b5000464122945dd255a97579eda` |
| `scripts/install_wizard.sh` | 20945 | `3dc68823253935231afb0f0024728d0664aea38b9cd9ef776f27beacb0349f3e` |
| `scripts/warden-tracefs-grant.sh` | 7938 | `8067533d66b8d7c806cb71fa08e4409227d40cab014e2cee2ac54b414346d5ab` |
| `scripts/hardening/warden-os-hardening-profile.toml` | 1755 | `76f2b08331e417c8406723a846c1acae38b47fa360eac293cefa55e514aff1bb` |
| `scripts/hardening/verify_os_hardening.sh` | 6996 | `5ae5ed68fc29503d30c96f366a604b2722d4d175dec0671edfcebefcfc52c009` |
| `systemd/warden.service` | 15143 | `ac2bd6ff3802afd34d068db78d6b63bde99c87277877f8cd84031f371e5b02d9` |
| `systemd/warden-tracefs.service` | 3573 | `1a082a0255e330a83e0b2f76eb53675edb2874e259ba39d0c2b8ec8ec6970452` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden-bpf.service` | 5086 | `96af8be350a0265879f3c222ead844b682c690f02b85b623bcbcf36def7dbdad` |
| `systemd/warden-bpf.socket` | 684 | `9dce3609fdd980d3b658f765a7c472ddffc69d043ed91ce2a2ecb6663d8f5219` |
| `systemd/warden-priv.service` | 4847 | `53bc18e0c10e7103d28dd6f8f6f19a09e80967cbb9fb1e666a85f7e784a0c790` |
| `systemd/warden-priv.socket` | 637 | `0d03cdf465acdc561f94d3c02537d2292f919c079af17f3f5d3bf75f8c126011` |
| `systemd/warden.sysusers` | 459 | `062c020bb5477db3a1c5ecac59209249113acf64d89fd93e1dbe5ddc53534a60` |
| `systemd/warden-broker.conf.example` | 2380 | `e20e844c65f0fd7c3f9ec7455746cf4da07f29ac22685f53e76102f85f4e2729` |
| `systemd/warden-priv.conf.example` | 2938 | `47cd94903c13c47ebc01d4f8d323dbd1593b3e5f42587723654168c2fcab32c7` |
| `systemd/warden-xdp.conf.example` | 770 | `2c88fbbb59fb053a7d1692e1aa36cb2c92c1b0e75599e9db9751423fd6809809` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 61604 | `bccec13cb2fddc5593d9bdd45d524c1bb58d3d006c84066fddf2c4418aed6c26` |
| `bpf/warden.bpf.c` | 271293 | `2f46b778f838741777d0a86638b793272946d225d64710b4262957280c339cfd` |
| `bpf/warden.bpf.o` | 2208392 | `296b0174fd2fe125a1c2bc1010b136956f83af96949e83e5b5ad9fa52742f7c6` |
| `bpf/.built-from` | 130 | `6de9fba4a1f1581dd7af719434af612142e58fc1f3b3ce4b6c1ab7af69f1b7cb` |
| `docs/release/warden_beta2.spdx.json` | 92462 | `f24c2e59a751428b6d0796a712818ff245b1492ecc54a5b0ed51c3a9836d3a47` |
| `target/release/warden` | 11529512 | `01e9799bd1fd277e1465a3c4bac21aa18ce447b19af579564675df56ce11269a` |

## Userspace Source Modules (`src/**/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 16669 | `8a140052478b783e8f145404876d451ab9b889c87951d49d427d03df84e9c72c` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 30848 | `e378aeddfa6622e250b7c035590b143a14edb344f1207e1d918430dac83d5d87` |
| `src/binary_provenance.rs` | 112766 | `3b9dddd6d40b050a1a31655723f9812cd1a61c503f360679dbc766e2fcd558d9` |
| `src/blind_spots.rs` | 94860 | `a35414a7bbc2e4abc994b9f07f601f708d6ae9358822532270c1365eb63c3b48` |
| `src/bounded_lru.rs` | 3508 | `faa5a61c623b7cde183553e11f41dd56911ba9f001fe6a6030cbb08d69e80096` |
| `src/bridge.rs` | 127059 | `c860406592ae253a1be85c807bfc7d69f6bf368c94e9615f1bf7df086ae1f00d` |
| `src/broker.rs` | 62870 | `c8e035bd0837f76e1d65c9901bfc2e5c097dade86969bfcd77ce54b69e11d328` |
| `src/broker/metadata.rs` | 18186 | `ef36cfd785c5d6eb3a1ad7480c314b4be4ee39c95a3f4685a70c0f6bd96cd2be` |
| `src/broker/session.rs` | 22068 | `dad859d863f239c9c3e64c43fe4b8a3967249e6638afa0e8fd5a8792e328d52d` |
| `src/broker/tests.rs` | 49277 | `39a8ff578c6d8d26da11bcb0f636bc1fca0bc136f26f6eef02f0a30ec0115ffa` |
| `src/btf_compat.rs` | 58308 | `81552bea90d9274a6d849253ac8b3cb0ff6b4661546c11e8a7d124c870ff00d3` |
| `src/c2.rs` | 71920 | `4801a4af837c8adfe3407c4996c8c3a0adfc4b62195f12ecbb535ec6fd439626` |
| `src/cis_audit.rs` | 65717 | `1df520fc4ec43353aaa081c87065bb9c2a21cd435ee07575915ce623442ff103` |
| `src/cloud_ai_defense.rs` | 27976 | `6931bda643cd30cac148719ce599d2f968fbeed9aaafe99bbd5ae6a9d894d964` |
| `src/cloud_sync.rs` | 224836 | `c8d9ee71f48569316d1f86919278a2f437d1599c1fa8ccfcb58edcf6f2e90e31` |
| `src/cloud_sync/tests.rs` | 77351 | `c3b9b3dd0c077ae106fcec298e1d1c9d6728e7b7921b0ee7f196be7d9e2ff672` |
| `src/config.rs` | 196201 | `94bfdbe3e2ad00d12bfa86130f79cd61e55369294adbae93b192158e0371f3ef` |
| `src/config/tests.rs` | 87223 | `803177eb8b50c2b895c30921487f33eb3fd170b3887560c84c7dcf10b5198ca2` |
| `src/config_engine.rs` | 90620 | `c660b82c60fe4f0eeb9ebcd370a669c25241fbbe09bb5074d07918d6110e47ac` |
| `src/containment.rs` | 58655 | `0a51ba95e64d70b15bc1ddb910962eb1aa816a00f922bbcc15b056088934ffeb` |
| `src/coverage_upgrade.rs` | 41992 | `d7b135d8b768502b99b0e1f432417539ebcfb03d6236ac8913f715b6a3663781` |
| `src/crypto.rs` | 2098 | `1c38e8f5b124dc78dbaa0efad9f20f212a1320c2ab3472b68ec372fd125cd266` |
| `src/daemon.rs` | 348483 | `2c9ff52114f8d064b071f36d46f8fc0cdc108d6ca1401be847257c71e25769ec` |
| `src/deliver.rs` | 220920 | `18359cab7b10f64db0bd00ad41d263f2f6e795188f83e6e8f23e192f34958099` |
| `src/detect.rs` | 185409 | `fdef896573beb91e991eb6eaa7afe92c627696215267c71a3c5883d78dc9733e` |
| `src/detect/access.rs` | 11720 | `02249599630aad2bf779daf912694185fedd914fcac85273fa4b0d2dfe6bcc43` |
| `src/detect/bpf.rs` | 23143 | `d49e73cc596373f30544c8631af3030d76651bcdde02f18dedd138d1acd23f88` |
| `src/detect/connect.rs` | 31308 | `b6545d56ae896f7a8b199ab31909e8c4ddde746ba235e4e3d3d07555c5a3e9a7` |
| `src/detect/coverage.rs` | 32368 | `9283b0b20b7c4d4ee65e7cc867f1cf8814a36ae68b9694b3f4c14f1e9e6fb5f4` |
| `src/detect/creds.rs` | 32271 | `b243c3fc2138f0e242cc84d3921a1f214cd21ac447df254193917531c5372ba3` |
| `src/detect/exec.rs` | 41555 | `4339ffd55bb7029a43fb6a038d3a60c420ab1228e5e02a613710d76f5710c5b9` |
| `src/detect/file.rs` | 16998 | `a5bdb72d2491a278cb614e3cc935dcdf0318cd7a9c56ee08ecaf3299c474f373` |
| `src/detect/mount.rs` | 33027 | `b4dfa04fba3b4d737aa75011bfd523df137adf2f7df02b907404260ff0906534` |
| `src/detect/services.rs` | 12878 | `78a768f91a7ebe2ed3ca53db3f20dce8c6cc00194a36f35ea09e01aa933269d4` |
| `src/detect/tests.rs` | 218271 | `ce162ceea1f362faacdfe1424cac0663873866a44b5607132d676e7a8635c306` |
| `src/doctor.rs` | 62565 | `de3fa443c457ce9abae9223e62ee51ebcd08a8676196b028c9f4eca5709fae27` |
| `src/dpi_meta.rs` | 82497 | `39cde14eea07e4869c33927967375574c81a26a15e406dd12a4ad0f7d8356041` |
| `src/egress.rs` | 128002 | `bbc42ec71b211d9cacffe286c5b20d394d5823a2c0fce10fd521741bf7b4b5ae` |
| `src/enterprise_guard.rs` | 30689 | `9324d7b735416f1f9ecf1de2b394e5a8339c7e0c9b41f61c0aa594aa2f4266ba` |
| `src/events.rs` | 166216 | `6453410520e7464f369bc2d5792951b43671d87d30cdc1155692d528c28ab7f6` |
| `src/explain.rs` | 111756 | `0b5dc2d1298b3188c48b6d10817b53af36d06d80f4f5d3880cf15d28b6304e28` |
| `src/fleet_context.rs` | 12945 | `447fe6f279b4bde39cac105e744ebc4a040ec7b0eb445e1cc88d2cfe7a3675bb` |
| `src/guard.rs` | 67362 | `65c592ccf0d3f4bed33c60c389bacd50a1712c83e59973b36e62bb2644442dfa` |
| `src/health.rs` | 126505 | `015db18a1a452b189d49e67f9298fe124182ed2c60c6e58e62b08068c3ca0f76` |
| `src/heartbeat.rs` | 48974 | `b7b15b615b48787527d8ee3db82b6b92762fd01d7e34dba068ff22ed1dc1a130` |
| `src/hmac.rs` | 7840 | `ea8d58521a71d1d3e691eab5acb8c96400105cfa9c37aeec55add1d7e5288aa0` |
| `src/incident.rs` | 17990 | `9019c04079908bb2444a1e1da62521b00fe808d56209fc1655d407928b67ee7f` |
| `src/inventory.rs` | 33252 | `94f7e98982d9aba87489c36464579da9eb71a0bb556be23cc41c0266196e5748` |
| `src/ioc_engine.rs` | 40164 | `3daa19157ad106690d6767d79dc4db97f8f46227f0ddcba033aca316e03a38ce` |
| `src/kernel_integrity.rs` | 75412 | `1462d0b3f16164bafe6f110ad38934427d2cdca008587a21d4190e8caf7eb069` |
| `src/lib.rs` | 1891 | `2dacce366afa2da71458237259fd4872e83e79cbf9dfc20404069141d747e531` |
| `src/lineage.rs` | 12215 | `272d2d208069161f338c8a7048ae3535e37d11d6b7e5f8ed881fd24f388b3e8c` |
| `src/loader.rs` | 37461 | `ac993088767f3645df2cddf27242f7b476d1cfc3c68513191bb154c76bc86da6` |
| `src/loader/attach.rs` | 72902 | `27abfa588635c93561b5809be5b6ca00c0a1331193c58701dba2b9ea106623ae` |
| `src/loader/broker_attach.rs` | 17712 | `089da8eead99ae5fe993a1e29d3a1dffdf38730d2689e21d4a99cd2ca7521e27` |
| `src/loader/broker_fds.rs` | 8305 | `452b5aa02f800434eb67024871de4d0976051f0be767e774be1e06ac9af3eb4a` |
| `src/loader/cgroup.rs` | 7402 | `37b84cb94d840eb95a8b0c2fefecfd3ba4bf88530ce418b3e00f86fc18ba2c07` |
| `src/loader/control.rs` | 39073 | `34d778ed06163814658a67f861ecd0a76fddfcfded482ac583f3e795502c4476` |
| `src/loader/guard_sync.rs` | 31362 | `3600a018c2127ddad5bc7c6ddb2169e67b6e6e59cd8916c47b9310bb54e0b39b` |
| `src/loader/inspection.rs` | 39078 | `a8c2c8924f4b9c279b38fe0936196f0267fa2c9ff945f8c052d518e01f33b193` |
| `src/loader/object.rs` | 1605 | `615509c14f54e1809313fbbe18b65e81eb6d72684172c6c37a86459b89f5cbc1` |
| `src/loader/perf_gate.rs` | 4554 | `59acc0ad11156bf1c38727f4788143f26cbd2149a333fd67d7eeef4effc5242c` |
| `src/loader/tests.rs` | 35701 | `7ee5f90ca8326cda39a5bba1233a150d6a832b346bc0842f588c5bea9949c903` |
| `src/main.rs` | 310 | `4254375c020fdaecd802b3b0426b2d476a438b57791a3ca2b04765f5a6521dac` |
| `src/main_tests.rs` | 38603 | `9e9b309f4bf61cc312677cc675720efd73e2de47a1e00f8c31ee5214581d3b77` |
| `src/net_canon.rs` | 5453 | `d29c42ef8f717cabbac5708385ef4d8ab58656f37644979e4f851f5f5f059100` |
| `src/net_defense.rs` | 17457 | `2107fab017a38a7603490b329e815800807df67048b1a109f55dd1a38ed52b8b` |
| `src/net_sketch.rs` | 11493 | `ed811fecf2bc7a9f461c06a5da9f0d81870cada31d6010ec7f7273e2b87262a9` |
| `src/net_snap.rs` | 99605 | `de9740fed60807f527184ac1788c4f6fe38bbb46d5f4ef1e79d4d7bb469f0847` |
| `src/net_vol.rs` | 46402 | `eb56871d280d41050b7d43f1067c788fdef867b5c176c5d50f0b7058f220a8b9` |
| `src/network_intel.rs` | 62929 | `a5dc8468a3b58cdce9382b3f9c4432a639318940b14376a9f082dd8ab9caa8c7` |
| `src/os_hardening.rs` | 91381 | `55ae5bf9a854f2decd2aacabed2527a80eb313e3683e63fce2a19780043d6164` |
| `src/persistence.rs` | 73753 | `608d8a2c61a098410fb1b8c98798846c4266fef32ccbc3312df93db2b5fd13d0` |
| `src/policy.rs` | 14869 | `684091f6d437dab468512bfa7bbeec9974d8c9b5923b0b2f3e4cfaaffb9bc30d` |
| `src/priv_broker.rs` | 70422 | `4e381e96d9bd12d5375c64e791032975245a0eaac04f1657c716eae9acb5291a` |
| `src/priv_broker/tests.rs` | 30997 | `f5adbd473ccd006932817ea36b535ce8b0feb1a65bbca285e0f5c49be9e09dde` |
| `src/privilege.rs` | 24034 | `f20962365d6d769905b22de63abface4ab5ddeda281368c1f2157001e250cb3f` |
| `src/proc_reader.rs` | 11586 | `3714a7c8562bffe3a86ffa640ac0bc4cd8340e98cee84dba7a125b7d9c65b845` |
| `src/process_identity.rs` | 43964 | `4a7d22cb1d962b645c2349ad21c6b203dbe355ad6667b349595bdfbb02ef9e00` |
| `src/procscan.rs` | 82511 | `8f1c57ecd373af3f975288ea24bbbf4cd4f9ac1d9ee04118287a405129ca0a22` |
| `src/quarantine.rs` | 68123 | `ddc7ad088ed3d6e4a8a385cf8a8577134ddcc58f9edffba882aee673126362fa` |
| `src/ransomware_defense.rs` | 36846 | `f8d2e056156da9963ca132e27ada6ff8a07c42d20cfffb95f3f8d9afa167f6f1` |
| `src/remote_control.rs` | 60440 | `8637eb6075bda463ae9c2d988c4b15b7f98505fe092073f6b4bd7c2cfa4de3cb` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 87609 | `dbb277f4378eea0a4cc741bdc746c835bc11bbbaa3133775a39632f422822788` |
| `src/rootkit_defense.rs` | 19206 | `d94261b4a0a758c010772087e6f020077acae5e4bccdb3ba62178a7a97aaa325` |
| `src/rule_engine.rs` | 24600 | `ace8740f507132a28c39adca987cc71bc3764b2f7052dbaba30cd46bb9176295` |
| `src/safe_log.rs` | 21742 | `e003bb14c4051a584b06a0c7a9cb9cbc464ed23a2d3a1efa122eeb21398eef83` |
| `src/secure_fs.rs` | 82872 | `8708438bda3ba26493389add28868bc5b5d0a79f81eb0fa7706c7fd15327ca49` |
| `src/siem_export.rs` | 27539 | `89099af0423aa106c5e3ad808a564f198e4564e23675655ea54f55b2375f05ba` |
| `src/socket_coverage.rs` | 46210 | `f39f1fde49608d42045642fd936ac38241d66b69d04f39a5de64421e06727d45` |
| `src/stage3_hardening.rs` | 48110 | `1d60ba4e954a1d791dc3cdb077841e4e49eb0b0e5c74922fd5175ae6ef0aef30` |
| `src/systemd_notify.rs` | 5491 | `15acf6fb3ce3e80b91c42ba50ad15d0919cc48667be3874343098309c9f5c1e7` |
| `src/taint.rs` | 30470 | `a9dfb90f07b4a734315d2681198c55eedacdadc4f11c15e85f705edde55028b6` |
| `src/telemetry.rs` | 56472 | `590d3c243761905efafa6fc05ba0835fb949509ea7870a1cb9cf48ab5c570473` |
| `src/threat_intel.rs` | 37565 | `03ab48b9fff3329f450e68d897ef85fece816549fe6499e40c39d052a74732dc` |
| `src/tls.rs` | 12009 | `0422d113547171e821aab11e3320b09458e59b3a67db29d77eca1dc9fb7d3623` |
| `src/tls/tests.rs` | 21274 | `8f0f1e616aa7153026371fdefac7bd254de88d21ce519aef34f2260ef0aa07a2` |
| `src/wire_tap.rs` | 64572 | `3d7bb731ead32afb670087d728c8d0b3084980b6287cf0d820ea3f360231bc02` |
| `src/xdp.rs` | 86658 | `ae6fd6e1e92b9911eba65ac12b94d745800da7b5e938ebad361f9ce67b2090d5` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden
```
