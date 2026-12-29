# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-29T17:59:10Z`
- **Source Revision**: `505602842b78a9c8d1fb994c390a8da957f18022`
- **Rust modules (`src/**/*.rs`)**: `107`
- **Qualification Notice**: Current artifact digest `8d7a2ddc0f84…` (`warden`) (full SHA-256: `8d7a2ddc0f84d111df3c3dcefa32e29edc93d6a66f41eddb3c66561dfd234a1d`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1916 | `89eda944ea308834c4c95ec93e9b464e2105b0d168587a275f0d295be8dd1024` |
| `Cargo.lock` | 21755 | `e33e46f3cccfc7931ebf584994282257e6b48f2436dd071480e71f4741f8feec` |
| `Makefile` | 13323 | `3a129b8428f73f8d82139f1e8c35c467f1672f1155a782f34e7f5d7c39ec4735` |
| `config/warden.toml` | 70428 | `1491ac239551868f57bcc4b37bec24e2c543b5000464122945dd255a97579eda` |
| `scripts/install_wizard.sh` | 20814 | `c6866e512d4c355dfb50b14536a2012f69f4aec42aa3d60327b83add4d4baec7` |
| `scripts/warden-tracefs-grant.sh` | 7938 | `8067533d66b8d7c806cb71fa08e4409227d40cab014e2cee2ac54b414346d5ab` |
| `scripts/hardening/warden-os-hardening-profile.toml` | 1755 | `76f2b08331e417c8406723a846c1acae38b47fa360eac293cefa55e514aff1bb` |
| `scripts/hardening/verify_os_hardening.sh` | 6996 | `5ae5ed68fc29503d30c96f366a604b2722d4d175dec0671edfcebefcfc52c009` |
| `systemd/warden.service` | 15143 | `ac2bd6ff3802afd34d068db78d6b63bde99c87277877f8cd84031f371e5b02d9` |
| `systemd/warden-tracefs.service` | 4061 | `baf4b99f3dfcb0d9ad1a004673352e57d91d6ab347bba5e6c2ab984dfc5c1dec` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden-bpf.service` | 5086 | `96af8be350a0265879f3c222ead844b682c690f02b85b623bcbcf36def7dbdad` |
| `systemd/warden-bpf.socket` | 684 | `9dce3609fdd980d3b658f765a7c472ddffc69d043ed91ce2a2ecb6663d8f5219` |
| `systemd/warden-priv.service` | 4847 | `53bc18e0c10e7103d28dd6f8f6f19a09e80967cbb9fb1e666a85f7e784a0c790` |
| `systemd/warden-priv.socket` | 637 | `0d03cdf465acdc561f94d3c02537d2292f919c079af17f3f5d3bf75f8c126011` |
| `systemd/warden.sysusers` | 459 | `062c020bb5477db3a1c5ecac59209249113acf64d89fd93e1dbe5ddc53534a60` |
| `systemd/warden-broker.conf.example` | 2380 | `e20e844c65f0fd7c3f9ec7455746cf4da07f29ac22685f53e76102f85f4e2729` |
| `systemd/warden-priv.conf.example` | 2938 | `47cd94903c13c47ebc01d4f8d323dbd1593b3e5f42587723654168c2fcab32c7` |
| `systemd/warden-xdp.conf.example` | 1371 | `c558879047196f78b01f1c3c4a8f74a6c5b71ee9a4395ebe3d92c18a2b74c97b` |
| `systemd/warden-xdp-enforce.conf.example` | 1309 | `111087588fd9ccc7b844f82b63794b1f01d6fcbbda2447b30d5388de3b774a7d` |
| `systemd/warden-observe-minimal.conf.example` | 1720 | `62c39e58473477ed5ea827a6ce688eab28e72356089ccf7bc1b08658aff1daa7` |
| `bpf/warden.h` | 61604 | `bccec13cb2fddc5593d9bdd45d524c1bb58d3d006c84066fddf2c4418aed6c26` |
| `bpf/warden.bpf.c` | 277071 | `e31e50e37c0d92378ea56d32762087b783b23a186faa7bae52fe772244c883d6` |
| `bpf/warden.bpf.o` | 2190632 | `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90` |
| `bpf/.built-from` | 130 | `640a06a8aacbd8f86a9a63d96f32fc8d6df62605bd63c056fe0e6ee990163bb5` |
| `docs/release/warden_beta2.spdx.json` | 96836 | `1476b610be11e6c327ec2ba64e645054fcc5ada03cecfed0325a577843751993` |
| `target/release/warden` | 11553136 | `8d7a2ddc0f84d111df3c3dcefa32e29edc93d6a66f41eddb3c66561dfd234a1d` |

## Userspace Source Modules (`src/**/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 16669 | `8a140052478b783e8f145404876d451ab9b889c87951d49d427d03df84e9c72c` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 30848 | `e378aeddfa6622e250b7c035590b143a14edb344f1207e1d918430dac83d5d87` |
| `src/binary_provenance.rs` | 112766 | `3b9dddd6d40b050a1a31655723f9812cd1a61c503f360679dbc766e2fcd558d9` |
| `src/blind_spots.rs` | 94860 | `a35414a7bbc2e4abc994b9f07f601f708d6ae9358822532270c1365eb63c3b48` |
| `src/bounded_lru.rs` | 3508 | `faa5a61c623b7cde183553e11f41dd56911ba9f001fe6a6030cbb08d69e80096` |
| `src/bridge.rs` | 127026 | `214f088d2c477888cd44cf6eedd7deabb2de877550604fe4c0bacbb8ed9f9c2a` |
| `src/broker.rs` | 70084 | `e8e9a171452e9a9783b268413c1d35fde40fd245814b7f8f2e2a984d43ae2e5a` |
| `src/broker/metadata.rs` | 18186 | `ef36cfd785c5d6eb3a1ad7480c314b4be4ee39c95a3f4685a70c0f6bd96cd2be` |
| `src/broker/session.rs` | 22068 | `dad859d863f239c9c3e64c43fe4b8a3967249e6638afa0e8fd5a8792e328d52d` |
| `src/broker/tests.rs` | 52170 | `189d7a8c73be3d62db053438d1d122e35473fd6910d2812bf8c80b250ec8afe1` |
| `src/btf_compat.rs` | 58308 | `81552bea90d9274a6d849253ac8b3cb0ff6b4661546c11e8a7d124c870ff00d3` |
| `src/c2.rs` | 71920 | `4801a4af837c8adfe3407c4996c8c3a0adfc4b62195f12ecbb535ec6fd439626` |
| `src/cis_audit.rs` | 65717 | `1df520fc4ec43353aaa081c87065bb9c2a21cd435ee07575915ce623442ff103` |
| `src/cloud_ai_defense.rs` | 27976 | `6931bda643cd30cac148719ce599d2f968fbeed9aaafe99bbd5ae6a9d894d964` |
| `src/cloud_sync.rs` | 226604 | `6fc6d7f16ae47c5320f1e932c3ad587518e70775c3201c1dace8ee380a5110ab` |
| `src/cloud_sync/tests.rs` | 80291 | `3cbe6bd6e6b434594deb969cc5e9df883c49f32bb2bb6700d519544345d11c2e` |
| `src/config.rs` | 196201 | `94bfdbe3e2ad00d12bfa86130f79cd61e55369294adbae93b192158e0371f3ef` |
| `src/config/tests.rs` | 87223 | `803177eb8b50c2b895c30921487f33eb3fd170b3887560c84c7dcf10b5198ca2` |
| `src/config_engine.rs` | 90620 | `c660b82c60fe4f0eeb9ebcd370a669c25241fbbe09bb5074d07918d6110e47ac` |
| `src/containment.rs` | 58655 | `0a51ba95e64d70b15bc1ddb910962eb1aa816a00f922bbcc15b056088934ffeb` |
| `src/coverage_upgrade.rs` | 41992 | `d7b135d8b768502b99b0e1f432417539ebcfb03d6236ac8913f715b6a3663781` |
| `src/crypto.rs` | 2098 | `1c38e8f5b124dc78dbaa0efad9f20f212a1320c2ab3472b68ec372fd125cd266` |
| `src/daemon.rs` | 348483 | `2c9ff52114f8d064b071f36d46f8fc0cdc108d6ca1401be847257c71e25769ec` |
| `src/deliver.rs` | 220920 | `18359cab7b10f64db0bd00ad41d263f2f6e795188f83e6e8f23e192f34958099` |
| `src/detect.rs` | 185604 | `8f51e7907df45d4b7276531515897e6f2ab622a165359674bf6a736b482508ea` |
| `src/detect/access.rs` | 11744 | `a9ee7bf069e9719c961bd759ca6cd22571cbe31ad67391757d4a17f2729853c3` |
| `src/detect/bpf.rs` | 23143 | `d49e73cc596373f30544c8631af3030d76651bcdde02f18dedd138d1acd23f88` |
| `src/detect/connect.rs` | 30084 | `4616b67c4c8897cb41fea063c0cd2de8aba028fca9f870f079eacbce20a2f07a` |
| `src/detect/coverage.rs` | 32368 | `9283b0b20b7c4d4ee65e7cc867f1cf8814a36ae68b9694b3f4c14f1e9e6fb5f4` |
| `src/detect/creds.rs` | 32271 | `b243c3fc2138f0e242cc84d3921a1f214cd21ac447df254193917531c5372ba3` |
| `src/detect/exec.rs` | 41555 | `4339ffd55bb7029a43fb6a038d3a60c420ab1228e5e02a613710d76f5710c5b9` |
| `src/detect/file.rs` | 17040 | `625c3fa867e3ce950926c061d85ce60fe0749518042c23297d1948c74f1f3460` |
| `src/detect/mount.rs` | 33027 | `b4dfa04fba3b4d737aa75011bfd523df137adf2f7df02b907404260ff0906534` |
| `src/detect/services.rs` | 12878 | `78a768f91a7ebe2ed3ca53db3f20dce8c6cc00194a36f35ea09e01aa933269d4` |
| `src/detect/tests.rs` | 221072 | `9e8eb1d656df2dfd39a6ca21c8fd2a12eb9faa549b3bbfcbdb2422124a74251b` |
| `src/doctor.rs` | 62565 | `de3fa443c457ce9abae9223e62ee51ebcd08a8676196b028c9f4eca5709fae27` |
| `src/dpi_meta.rs` | 82497 | `39cde14eea07e4869c33927967375574c81a26a15e406dd12a4ad0f7d8356041` |
| `src/egress.rs` | 128002 | `bbc42ec71b211d9cacffe286c5b20d394d5823a2c0fce10fd521741bf7b4b5ae` |
| `src/enterprise_guard.rs` | 30689 | `9324d7b735416f1f9ecf1de2b394e5a8339c7e0c9b41f61c0aa594aa2f4266ba` |
| `src/events.rs` | 166216 | `6453410520e7464f369bc2d5792951b43671d87d30cdc1155692d528c28ab7f6` |
| `src/explain.rs` | 111756 | `0b5dc2d1298b3188c48b6d10817b53af36d06d80f4f5d3880cf15d28b6304e28` |
| `src/fleet_context.rs` | 12945 | `447fe6f279b4bde39cac105e744ebc4a040ec7b0eb445e1cc88d2cfe7a3675bb` |
| `src/guard.rs` | 67362 | `65c592ccf0d3f4bed33c60c389bacd50a1712c83e59973b36e62bb2644442dfa` |
| `src/health.rs` | 126505 | `015db18a1a452b189d49e67f9298fe124182ed2c60c6e58e62b08068c3ca0f76` |
| `src/heartbeat.rs` | 48902 | `7bda60b1e2a787f89227b5e149f85ca474dcf3f29220f7438543c636878868a3` |
| `src/hmac.rs` | 7840 | `ea8d58521a71d1d3e691eab5acb8c96400105cfa9c37aeec55add1d7e5288aa0` |
| `src/incident.rs` | 17990 | `9019c04079908bb2444a1e1da62521b00fe808d56209fc1655d407928b67ee7f` |
| `src/inventory.rs` | 33252 | `94f7e98982d9aba87489c36464579da9eb71a0bb556be23cc41c0266196e5748` |
| `src/ioc_engine.rs` | 40164 | `3daa19157ad106690d6767d79dc4db97f8f46227f0ddcba033aca316e03a38ce` |
| `src/kernel_integrity.rs` | 75412 | `1462d0b3f16164bafe6f110ad38934427d2cdca008587a21d4190e8caf7eb069` |
| `src/lib.rs` | 1908 | `3150de870db401bb5fa69c69149c9929f196565c7c13f01da975260ef4161b0b` |
| `src/lineage.rs` | 12215 | `272d2d208069161f338c8a7048ae3535e37d11d6b7e5f8ed881fd24f388b3e8c` |
| `src/loader.rs` | 38580 | `e1a75f14e2946602dcac5bea8b7b80edf9cacb55909b8f6d5c72f1ab5024b25a` |
| `src/loader/attach.rs` | 73103 | `19a69c87f160c659c02beb6d0fb75d972a4818ae1416f4c5ce23ec17a3dab56b` |
| `src/loader/broker_attach.rs` | 17712 | `089da8eead99ae5fe993a1e29d3a1dffdf38730d2689e21d4a99cd2ca7521e27` |
| `src/loader/broker_fds.rs` | 8305 | `e6de23affb24a553b3e6e9fefc5c94486229794ed92025f22862e5abed9420c5` |
| `src/loader/cgroup.rs` | 7402 | `37b84cb94d840eb95a8b0c2fefecfd3ba4bf88530ce418b3e00f86fc18ba2c07` |
| `src/loader/control.rs` | 39073 | `34d778ed06163814658a67f861ecd0a76fddfcfded482ac583f3e795502c4476` |
| `src/loader/guard_sync.rs` | 31362 | `3600a018c2127ddad5bc7c6ddb2169e67b6e6e59cd8916c47b9310bb54e0b39b` |
| `src/loader/inspection.rs` | 39078 | `a8c2c8924f4b9c279b38fe0936196f0267fa2c9ff945f8c052d518e01f33b193` |
| `src/loader/object.rs` | 1605 | `615509c14f54e1809313fbbe18b65e81eb6d72684172c6c37a86459b89f5cbc1` |
| `src/loader/perf_gate.rs` | 4554 | `59acc0ad11156bf1c38727f4788143f26cbd2149a333fd67d7eeef4effc5242c` |
| `src/loader/tests.rs` | 36992 | `d8eb25586734f095cdb21c7368dd80a79c4ce710433223db21e12c6beb25c098` |
| `src/main.rs` | 310 | `4254375c020fdaecd802b3b0426b2d476a438b57791a3ca2b04765f5a6521dac` |
| `src/main_tests.rs` | 38603 | `9e9b309f4bf61cc312677cc675720efd73e2de47a1e00f8c31ee5214581d3b77` |
| `src/net_canon.rs` | 8161 | `3fad284eedcfd47786fefd66c4742623dd956ffb5fdd8202a03f00e33fe47c89` |
| `src/net_defense.rs` | 17457 | `2107fab017a38a7603490b329e815800807df67048b1a109f55dd1a38ed52b8b` |
| `src/net_sketch.rs` | 11493 | `ed811fecf2bc7a9f461c06a5da9f0d81870cada31d6010ec7f7273e2b87262a9` |
| `src/net_snap.rs` | 99605 | `de9740fed60807f527184ac1788c4f6fe38bbb46d5f4ef1e79d4d7bb469f0847` |
| `src/net_vol.rs` | 46402 | `eb56871d280d41050b7d43f1067c788fdef867b5c176c5d50f0b7058f220a8b9` |
| `src/network_intel.rs` | 62929 | `a5dc8468a3b58cdce9382b3f9c4432a639318940b14376a9f082dd8ab9caa8c7` |
| `src/os_hardening.rs` | 91381 | `55ae5bf9a854f2decd2aacabed2527a80eb313e3683e63fce2a19780043d6164` |
| `src/persistence.rs` | 73753 | `608d8a2c61a098410fb1b8c98798846c4266fef32ccbc3312df93db2b5fd13d0` |
| `src/plugins.rs` | 2666 | `ee11634cf45f855a95c1529c0c773416e245ddb63c139d96ad4d50ebf2d14304` |
| `src/plugins/host.rs` | 23857 | `556b7d404beff99f6bfb8f8a121a28794ed7c7dca0457a69db9bf82765fade03` |
| `src/plugins/manifest.rs` | 26296 | `9f4858373637f75efe6ea2a852c669d7e18d8aec4ca0448896fa262a38048604` |
| `src/plugins/protocol.rs` | 11702 | `a5f07db490b65cb16fff25290c9c0d3cdea723e3910de3161f8c1a4353d85026` |
| `src/plugins/supervisor.rs` | 16479 | `7c61ef803fa4e095bf445a6fb80c9486843c50cbc24f6eb5f12a738c320f80e5` |
| `src/plugins/tests.rs` | 20832 | `35ea8414c3c5dec5eafdfeb51a0ec5cb14123dfa21f7b59d11a7551320e54bff` |
| `src/policy.rs` | 14869 | `684091f6d437dab468512bfa7bbeec9974d8c9b5923b0b2f3e4cfaaffb9bc30d` |
| `src/priv_broker.rs` | 70422 | `4e381e96d9bd12d5375c64e791032975245a0eaac04f1657c716eae9acb5291a` |
| `src/priv_broker/tests.rs` | 30997 | `f5adbd473ccd006932817ea36b535ce8b0feb1a65bbca285e0f5c49be9e09dde` |
| `src/privilege.rs` | 24034 | `f20962365d6d769905b22de63abface4ab5ddeda281368c1f2157001e250cb3f` |
| `src/proc_reader.rs` | 11586 | `3714a7c8562bffe3a86ffa640ac0bc4cd8340e98cee84dba7a125b7d9c65b845` |
| `src/process_identity.rs` | 48812 | `4d3e9a1ae0ade1954e4efe62729b80569bf2724ba3088352459b8ae938b1873c` |
| `src/procscan.rs` | 82511 | `8f1c57ecd373af3f975288ea24bbbf4cd4f9ac1d9ee04118287a405129ca0a22` |
| `src/quarantine.rs` | 68123 | `ddc7ad088ed3d6e4a8a385cf8a8577134ddcc58f9edffba882aee673126362fa` |
| `src/ransomware_defense.rs` | 36846 | `f8d2e056156da9963ca132e27ada6ff8a07c42d20cfffb95f3f8d9afa167f6f1` |
| `src/remote_control.rs` | 62773 | `faee8f803726f59e7d3cc568abcdf58464722d5f1d697dc5018f94f85a5390a9` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 87609 | `dbb277f4378eea0a4cc741bdc746c835bc11bbbaa3133775a39632f422822788` |
| `src/rootkit_defense.rs` | 19206 | `d94261b4a0a758c010772087e6f020077acae5e4bccdb3ba62178a7a97aaa325` |
| `src/rule_engine.rs` | 26326 | `4e967b68ab1e07abbe813cb60625405901a8c0e58445ea46925f77c8d7aa5f8c` |
| `src/safe_log.rs` | 27186 | `9720fb9894967c48ad684d84129b596e305e68372670dd29f13787b23400a251` |
| `src/secure_fs.rs` | 82872 | `8708438bda3ba26493389add28868bc5b5d0a79f81eb0fa7706c7fd15327ca49` |
| `src/siem_export.rs` | 27694 | `95e4e436d60d845e94459b24bde71ee70577c094d9772a1fe41da535651561a7` |
| `src/socket_coverage.rs` | 46210 | `f39f1fde49608d42045642fd936ac38241d66b69d04f39a5de64421e06727d45` |
| `src/stage3_hardening.rs` | 48110 | `1d60ba4e954a1d791dc3cdb077841e4e49eb0b0e5c74922fd5175ae6ef0aef30` |
| `src/systemd_notify.rs` | 5491 | `15acf6fb3ce3e80b91c42ba50ad15d0919cc48667be3874343098309c9f5c1e7` |
| `src/taint.rs` | 30470 | `a9dfb90f07b4a734315d2681198c55eedacdadc4f11c15e85f705edde55028b6` |
| `src/telemetry.rs` | 56472 | `590d3c243761905efafa6fc05ba0835fb949509ea7870a1cb9cf48ab5c570473` |
| `src/threat_intel.rs` | 37565 | `03ab48b9fff3329f450e68d897ef85fece816549fe6499e40c39d052a74732dc` |
| `src/tls.rs` | 12346 | `65be8421d8bcf0befec40b45a6428f98304303270668d612b1f7c3e761b91566` |
| `src/tls/tests.rs` | 22010 | `aa71b14c033a03edf27a99989b743d6685a36ace1cb4376c0aa627ed529ca33a` |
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
