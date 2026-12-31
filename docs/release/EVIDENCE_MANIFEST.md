# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-31T20:26:09Z`
- **Source Revision**: `4c375adbb1706e5dad558e1bfde15ee8fd538ba2`
- **Rust modules (`src/**/*.rs`)**: `107`
- **Qualification Notice**: Current artifact digest `71248152e054…` (`warden`) (full SHA-256: `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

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
| `docs/release/warden_beta2.spdx.json` | 97550 | `ead2d1b8ba301198fdcbde031dd796f987b37f1e9c98430437b9d9f89a65d01b` |
| `target/release/warden` | 11553976 | `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` |

## Userspace Source Modules (`src/**/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 16641 | `904f028d977f4ee16ae602637e50aae4fca3afc2ce7bf4a7042e90fbfdd0a062` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 30882 | `9c2376e5cec9c86daa7fead5240307224a89d10e4836ba97d67f0205e774169f` |
| `src/binary_provenance.rs` | 112836 | `f965a1d4ca6101b0b8682261c55e7e04f65a3055a229c41f81dd8732c8057528` |
| `src/blind_spots.rs` | 94802 | `3f5dd06ca4451df50e675ac510c32ec237d32af3d5d794047282fb9cedb4c961` |
| `src/bounded_lru.rs` | 3497 | `7b2ca5cfb505b1efc85dbcbaa3ef4e188770a8e082215885cbcab94addff745b` |
| `src/bridge.rs` | 127044 | `c5ded7705ce3813aaec05551df541831a889ddfc606d4e434c6b84f1c7e7baf7` |
| `src/broker.rs` | 70246 | `8436f1c4265ae4ebe1b6949f5034d0cbc53f23d4407434711bf20cf9a340dfb2` |
| `src/broker/metadata.rs` | 18186 | `ef36cfd785c5d6eb3a1ad7480c314b4be4ee39c95a3f4685a70c0f6bd96cd2be` |
| `src/broker/session.rs` | 22147 | `aba9568a0e2830a4ad1225f39d2520fe24ed2709309ffbb81a65a6927fb0531a` |
| `src/broker/tests.rs` | 52226 | `4655ba2f69c8ba55dff3a5baf756dbf0e8ae76608a15cb4218b0c81e8ec29d29` |
| `src/btf_compat.rs` | 58308 | `81552bea90d9274a6d849253ac8b3cb0ff6b4661546c11e8a7d124c870ff00d3` |
| `src/c2.rs` | 71856 | `9bf81ce86f80a31571f44e7917f412c563e1f9092a9eea36f2a256235a084349` |
| `src/cis_audit.rs` | 65885 | `3688340a3f50cfa915276b9b278a572b15ab54ebca7928589fee62d5171944ab` |
| `src/cloud_ai_defense.rs` | 28037 | `8c681c7195e6d5988e9061475f82d9bf12be5f5e96b27d0b118c08dbd4553b70` |
| `src/cloud_sync.rs` | 227029 | `3f07a3bff665d551ae2c27bf1b2651a4b84feb340ec4699504e6d4cdbfc57ec4` |
| `src/cloud_sync/tests.rs` | 80520 | `4e57022c5ac9ecd762629f65c945da4cfc6a6a51f266012029e25922d899efec` |
| `src/config.rs` | 196526 | `b4607768851bd2954694450f371395db00b4f0328d71738e44b3817ded9f4abb` |
| `src/config/tests.rs` | 87210 | `0eb9e451d2309f2b9dfa09b271e390a69a23bcc6f008fa5126198b317c41f8ae` |
| `src/config_engine.rs` | 90569 | `dc192e6213cec71923f5a975339e638ba4260e6d6cf5a28af71c74bc10416196` |
| `src/containment.rs` | 58685 | `ce66477039d523cc3c6cc42f633429dcbe08713dc02ef6a7c5faed2bb2e1d8fd` |
| `src/coverage_upgrade.rs` | 41974 | `bff7353dcc80b88c22ecddea806e306b0a3512dbf54b461ad8776e79e721a2b5` |
| `src/crypto.rs` | 2098 | `1c38e8f5b124dc78dbaa0efad9f20f212a1320c2ab3472b68ec372fd125cd266` |
| `src/daemon.rs` | 351037 | `992597b9816138dc19a456a4be7c073ca346102a70e73764137508ea43b7080a` |
| `src/deliver.rs` | 222807 | `8a84585f37a490bca8db8f96e1df2a0e3cd2861f9d8541fec4d5e568f469d490` |
| `src/detect.rs` | 185399 | `60300c5bfb1f6d354a2c54f55e977c6ab53f64c5973cc6442b24ab1b2c58b737` |
| `src/detect/access.rs` | 11744 | `a9ee7bf069e9719c961bd759ca6cd22571cbe31ad67391757d4a17f2729853c3` |
| `src/detect/bpf.rs` | 23290 | `17ca57e26bd2baf2ac64acd22f13435ec77eefe0fc647417b36357ec551504b7` |
| `src/detect/connect.rs` | 30124 | `206e9ebfe929c628a123ca12e21da77e9c930d7b506ad8737da727538e0a6ff1` |
| `src/detect/coverage.rs` | 32368 | `9283b0b20b7c4d4ee65e7cc867f1cf8814a36ae68b9694b3f4c14f1e9e6fb5f4` |
| `src/detect/creds.rs` | 32283 | `d998c0efc70c5a76c1de8694417a39429d692a0e856b16bd08863d86c97f10c4` |
| `src/detect/exec.rs` | 41555 | `4339ffd55bb7029a43fb6a038d3a60c420ab1228e5e02a613710d76f5710c5b9` |
| `src/detect/file.rs` | 17060 | `b9ea414c13a29d7a65e6238e517dca9fff6b1778575872dfefa8c2b521073d46` |
| `src/detect/mount.rs` | 33118 | `e218665e842baf8025f9bed0aad7e07be3290d4b4d8abfd60402091d5abd25e4` |
| `src/detect/services.rs` | 12902 | `3eb60fc6a14d9e96a29ebfcd096dcc39e32c5608b897f84db3ae5f434076b550` |
| `src/detect/tests.rs` | 221135 | `c53c72ea4d4167dd4e4ae169111c2375674639a3809a3d0291e4c99bdd6fb2fd` |
| `src/doctor.rs` | 62565 | `de3fa443c457ce9abae9223e62ee51ebcd08a8676196b028c9f4eca5709fae27` |
| `src/dpi_meta.rs` | 82620 | `9f52bf58a5eb6f39d8c75e31bf05b013b7aea3c35a0c9d2e012193727fbf3d9e` |
| `src/egress.rs` | 128312 | `473b6e5601979a2182f2cc29d699f97f54795e117a789ee3b8556eabd48af7ff` |
| `src/enterprise_guard.rs` | 30581 | `9cecc90a0ed5378aeda3ae7046ed7d5ab5462a212b316aa52c3af71d774ae9e1` |
| `src/events.rs` | 166228 | `4672c4afe1c53915479d9960ae8eac15b1838a7e86079cf57d5d7c154938c1be` |
| `src/explain.rs` | 111748 | `0d1b1c919098de14571a621f6429d41ce7c88f44f6b800ac2a367083aceca568` |
| `src/fleet_context.rs` | 12945 | `447fe6f279b4bde39cac105e744ebc4a040ec7b0eb445e1cc88d2cfe7a3675bb` |
| `src/guard.rs` | 67362 | `65c592ccf0d3f4bed33c60c389bacd50a1712c83e59973b36e62bb2644442dfa` |
| `src/health.rs` | 126505 | `015db18a1a452b189d49e67f9298fe124182ed2c60c6e58e62b08068c3ca0f76` |
| `src/heartbeat.rs` | 48942 | `a728313e96718974ad0f459bf386b1e9323cf40994106f5525fd59ff1aec5792` |
| `src/hmac.rs` | 7840 | `ea8d58521a71d1d3e691eab5acb8c96400105cfa9c37aeec55add1d7e5288aa0` |
| `src/incident.rs` | 17990 | `9019c04079908bb2444a1e1da62521b00fe808d56209fc1655d407928b67ee7f` |
| `src/inventory.rs` | 33252 | `94f7e98982d9aba87489c36464579da9eb71a0bb556be23cc41c0266196e5748` |
| `src/ioc_engine.rs` | 40198 | `12e94d265283f4327205dd90ed3c48da26e62fc84ba1d1b61fda5f73faef950a` |
| `src/kernel_integrity.rs` | 75458 | `dc0f8058f1423991198791cbf2d52078a2d2eda81ae5c76cb7d82eb293974d2c` |
| `src/lib.rs` | 1908 | `3150de870db401bb5fa69c69149c9929f196565c7c13f01da975260ef4161b0b` |
| `src/lineage.rs` | 12215 | `272d2d208069161f338c8a7048ae3535e37d11d6b7e5f8ed881fd24f388b3e8c` |
| `src/loader.rs` | 38558 | `57d9a1c03feeecd9997b80b3fe521e67d8189493f28a91f11f01b2ec5de5ee8b` |
| `src/loader/attach.rs` | 73215 | `04c225d4d866df69698e5d0f27b97b66a5849318657c9ff6c3eb8501f75461fe` |
| `src/loader/broker_attach.rs` | 19026 | `ff1a1295a4fed16faaea06935b24d2a29902b13314550df3dc9eab4ff2e68b46` |
| `src/loader/broker_fds.rs` | 8306 | `ef438475f3bca19b3fa5fc946ea8f2939c1842e3d5cf411f60e055e3fcecfa22` |
| `src/loader/cgroup.rs` | 7402 | `37b84cb94d840eb95a8b0c2fefecfd3ba4bf88530ce418b3e00f86fc18ba2c07` |
| `src/loader/control.rs` | 39073 | `34d778ed06163814658a67f861ecd0a76fddfcfded482ac583f3e795502c4476` |
| `src/loader/guard_sync.rs` | 31599 | `597a1deb3883a59a3f130d020ce7cba5b3bd889b62556104f276184edbbbfa8a` |
| `src/loader/inspection.rs` | 39078 | `a8c2c8924f4b9c279b38fe0936196f0267fa2c9ff945f8c052d518e01f33b193` |
| `src/loader/object.rs` | 1605 | `615509c14f54e1809313fbbe18b65e81eb6d72684172c6c37a86459b89f5cbc1` |
| `src/loader/perf_gate.rs` | 4554 | `59acc0ad11156bf1c38727f4788143f26cbd2149a333fd67d7eeef4effc5242c` |
| `src/loader/tests.rs` | 36911 | `ce8aea83a00d9ac6a23ac7ee01e7ff638dec1023b940b4d8537ea215b6a7198a` |
| `src/main.rs` | 310 | `4254375c020fdaecd802b3b0426b2d476a438b57791a3ca2b04765f5a6521dac` |
| `src/main_tests.rs` | 39388 | `c8871b48427e8ab9acd1817b7430d0f941724e0d7018b63ab04e3655721f3ee5` |
| `src/net_canon.rs` | 8413 | `01b074489bc60671f207d32944146f0ba0cd933563770abe41fb41fb17a98604` |
| `src/net_defense.rs` | 17457 | `2107fab017a38a7603490b329e815800807df67048b1a109f55dd1a38ed52b8b` |
| `src/net_sketch.rs` | 11427 | `bdb0bf519de669d06feaf726b813a738c074431b5cb83bf886e9e2573e902a80` |
| `src/net_snap.rs` | 99605 | `de9740fed60807f527184ac1788c4f6fe38bbb46d5f4ef1e79d4d7bb469f0847` |
| `src/net_vol.rs` | 46414 | `c735785335d8090cc0b4b0fdea29ad0666530fdf2788048c0ccac411ebdfea76` |
| `src/network_intel.rs` | 63071 | `b5eb21bddce0bd9868b9c4dc0422e13b54757e6c4bf13f93698154f779a7f8a9` |
| `src/os_hardening.rs` | 91381 | `55ae5bf9a854f2decd2aacabed2527a80eb313e3683e63fce2a19780043d6164` |
| `src/persistence.rs` | 73679 | `77b675dc92c6d326c09a6a656c52232ee3f7833de37edbfc6fa8325fe675585c` |
| `src/plugins.rs` | 2662 | `3a5fc5918835440db76411767829f9f2d3292e389a2cb9f4ae48c41874632390` |
| `src/plugins/host.rs` | 24018 | `a8100e411e7c20d53d197f07e26b7d6918fcff1e7faaf323346a464e18c8128d` |
| `src/plugins/manifest.rs` | 26296 | `9f4858373637f75efe6ea2a852c669d7e18d8aec4ca0448896fa262a38048604` |
| `src/plugins/protocol.rs` | 11670 | `f79f74acc47f8168ce8c2e00f1379cfaeb5e304e7c1e353751e7f4c59dd006b6` |
| `src/plugins/supervisor.rs` | 16419 | `ae8e87f32194f5ccce35f357aee37a56f21bd1386f8cb395f89b1b403b638c47` |
| `src/plugins/tests.rs` | 20957 | `5e568800f6b8692d81648ff1141e3036eea5d79faba4f3c9664d623b92856699` |
| `src/policy.rs` | 14869 | `684091f6d437dab468512bfa7bbeec9974d8c9b5923b0b2f3e4cfaaffb9bc30d` |
| `src/priv_broker.rs` | 70423 | `a6e344262c5665001a2ae0120b310b6face8be25304ddde6e904ff01a10436ef` |
| `src/priv_broker/tests.rs` | 30997 | `f5adbd473ccd006932817ea36b535ce8b0feb1a65bbca285e0f5c49be9e09dde` |
| `src/privilege.rs` | 24034 | `f20962365d6d769905b22de63abface4ab5ddeda281368c1f2157001e250cb3f` |
| `src/proc_reader.rs` | 11586 | `3714a7c8562bffe3a86ffa640ac0bc4cd8340e98cee84dba7a125b7d9c65b845` |
| `src/process_identity.rs` | 48882 | `91fee675508054d175b8c36498d6c9c3b5e4b4d81ea9b7b90cad297e8a4f7337` |
| `src/procscan.rs` | 82511 | `8f1c57ecd373af3f975288ea24bbbf4cd4f9ac1d9ee04118287a405129ca0a22` |
| `src/quarantine.rs` | 68758 | `49e54f127fb6907b5409bd779155fb9c1f04881f1f49a55fa06a090b4b942665` |
| `src/ransomware_defense.rs` | 36903 | `5b37a9856401260410b6c6d03829247a0dd619bbc3738007445adfd9d86eb3d2` |
| `src/remote_control.rs` | 62873 | `2d9f20f077d0fda2bc93e3043c2c03672be2ec76ab1f50cb998a6f5d11aebde3` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 87609 | `dbb277f4378eea0a4cc741bdc746c835bc11bbbaa3133775a39632f422822788` |
| `src/rootkit_defense.rs` | 19206 | `d94261b4a0a758c010772087e6f020077acae5e4bccdb3ba62178a7a97aaa325` |
| `src/rule_engine.rs` | 26413 | `4a162e72f57ba8a4692abe42abc09f9d884b17c2b55d1df7f457b56e40820e3e` |
| `src/safe_log.rs` | 27355 | `b823ce16f8e54b8f30f30e78d90751e6cee982b901894fe986be1a7a66b17cf0` |
| `src/secure_fs.rs` | 82861 | `bc27eae3049b05522fc32da586160a54309045b2df97b92368bee3b446b13ac4` |
| `src/siem_export.rs` | 27732 | `f54b670908cfeb8b21a0b0b4a990515b406e200fcbcb27858dfed28d124293ab` |
| `src/socket_coverage.rs` | 46271 | `74efcc56431a6afe3425f5ce2c0b72c522a6fd0ee872d7c2f8405a833d4cb76a` |
| `src/stage3_hardening.rs` | 48214 | `3ba22e0afb46fa34ca49a093f107ba3253ffb0898cb23dd53480c0301cac5a10` |
| `src/systemd_notify.rs` | 5491 | `15acf6fb3ce3e80b91c42ba50ad15d0919cc48667be3874343098309c9f5c1e7` |
| `src/taint.rs` | 30749 | `dbd12bb144f4bd86d89b0441577d85ac1cd6a77700159949156a56575c4ee6ef` |
| `src/telemetry.rs` | 56472 | `590d3c243761905efafa6fc05ba0835fb949509ea7870a1cb9cf48ab5c570473` |
| `src/threat_intel.rs` | 37565 | `03ab48b9fff3329f450e68d897ef85fece816549fe6499e40c39d052a74732dc` |
| `src/tls.rs` | 12346 | `65be8421d8bcf0befec40b45a6428f98304303270668d612b1f7c3e761b91566` |
| `src/tls/tests.rs` | 22010 | `aa71b14c033a03edf27a99989b743d6685a36ace1cb4376c0aa627ed529ca33a` |
| `src/wire_tap.rs` | 64747 | `36537381133728636c490c2f68e738712cc331503919241499c1cd1246a4ef6f` |
| `src/xdp.rs` | 87896 | `044a242ad1410e68e18757958c9ff9507441d8c337caf0e9ff67247fade30700` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden
```
