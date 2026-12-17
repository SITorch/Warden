# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-17T07:46:17Z`
- **Source Revision**: `ee0f9ee9af0f7ccac292ccf39b92ed4c14243d1f`
- **Rust modules (`src/*.rs`)**: `63`
- **Qualification Notice**: Current artifact digest `a5c297e8e41c…` (`warden`) (full SHA-256: `a5c297e8e41c2847a6f25e4c4f2af0f01faf711cf2754097caf2482520887a6d`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1554 | `56c21746c94de06c1e38179884467dc10a23b0882bd2e7b42938d91951beeaaa` |
| `Cargo.lock` | 16687 | `df1197d5f47bc61fcd936ff6ff1c1c987a6ef65955513405b019247fa03a7d0f` |
| `Makefile` | 11560 | `db719dcf1552bf5670bda150c00541766b010079b0987cfc52b99a1128b0259b` |
| `config/warden.toml` | 69072 | `d34c0d9b3163505c9294d3379161cf9b36c0003fdd63871e0f3944b774583ef2` |
| `scripts/install_wizard.sh` | 15896 | `fe9d5f3ac1881f70ce972db3cdd5b791dd8f9283be8e0e279cfbc97a7f1222ce` |
| `scripts/warden-tracefs-grant.sh` | 6829 | `a98ffdadff0870ee2b9cf7ebfb82c3986c41fb7cf6c054150d5fcdde44e4f140` |
| `systemd/warden.service` | 13658 | `49006daeccf4d82c966bac446a2d966e24e4339f0d720afae9ee98dd23898377` |
| `systemd/warden-tracefs.service` | 3573 | `1a082a0255e330a83e0b2f76eb53675edb2874e259ba39d0c2b8ec8ec6970452` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden.sysusers` | 152 | `ae37605e32ea37d1f935e5df76c3ff80839007a9b58a6252699cacd5fa386579` |
| `systemd/warden-xdp.conf.example` | 693 | `835e76c4f02cf20fc8063e0d12fb0d316d3127d4232f4304d2b6422363f7d4ba` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 58938 | `c756e51e72e9faf074351fe62bde5ba34066dfa81ac65834828d86b9ac3feeff` |
| `bpf/warden.bpf.c` | 194617 | `d2e4f84b4915df3584dc68f68142a32d67298df225195e199afce26ef9836bc1` |
| `bpf/warden.bpf.o` | 2063088 | `5cec550c4583b104f3b899f00e7616c8cae7ed9c569c59a34b1f36a8ec49e6b9` |
| `bpf/.built-from` | 130 | `a60eb5b6bad2d2e4b150361596e2ea7ed6d7f30532857778dee7c7e223e836ea` |
| `docs/release/warden_beta2.spdx.json` | 70027 | `ab0fb9ec762bb501083341a1730def16b46978355f923bc6bac6f5fa95d0886b` |
| `target/release/warden` | 9146784 | `a5c297e8e41c2847a6f25e4c4f2af0f01faf711cf2754097caf2482520887a6d` |

## Userspace Source Modules (`src/*.rs`)

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `src/anomaly.rs` | 13551 | `2878f5ce8d0c221102565b1d846037ead5797d2a3f62ea76fe8ae1fbf14ee879` |
| `src/arb.rs` | 12815 | `589b6f039051368860f71ad868c5b1875f191ecd46e8c810d45efdb378c316c8` |
| `src/audit_chain.rs` | 28324 | `6b7d0004cb819562faa220a58ffece37eb76acf76b9c93586550d2384a759ce4` |
| `src/binary_provenance.rs` | 107736 | `6ac385fb1ecf3605c23fcc4ca382aa3f251664ca64eb96a13a7171bece5ff944` |
| `src/blind_spots.rs` | 85612 | `c73750846dd00cb1866db499ee0069d13ac7e079a77abb22573e4c53d5af8b1f` |
| `src/bridge.rs` | 119650 | `e7a4d6f139f6ccf2ac2d1356681220b0cd2d0043be62b5fa8c73beecd9c9fae6` |
| `src/btf_compat.rs` | 41716 | `c26098ca6cffd0ff1770680c39db099e27a8449a58a04564b287dbd180c5df33` |
| `src/c2.rs` | 60627 | `2ebeca455dbdefc5dfb74030936480f86fb7b1240f378040ef690bd1169a7aeb` |
| `src/cis_audit.rs` | 30985 | `b116cd0584dab179f5c74e8c20f59e4cf92076a3ac5b1921ef6e977c4d5c4d27` |
| `src/cloud_ai_defense.rs` | 23835 | `3d426568849b4afee7e06000105caba2b9a1cce43ce591751b91bcf0b06f3308` |
| `src/cloud_sync.rs` | 256620 | `e07d01a3fddd4925ebea80fb0ef7d5e956bac44761fd413beb1b94d0f6b19e8a` |
| `src/config.rs` | 281305 | `584fd11ac7cf50453bf5bfbed11495b7e26768740fcb5f1ca1b52d96f8edfa52` |
| `src/config_engine.rs` | 78847 | `0e22bec7422aa329895469f1ed9489ad136c4de46f794eeac6376743597db3ad` |
| `src/containment.rs` | 35229 | `e8d43e9168507be6d9e13c8c0c958869d242351762d1fa6b0051eb28123fa36c` |
| `src/coverage_upgrade.rs` | 38596 | `75160a1baa47c1d92714a9ea191498ea8d0fc2798f4401678d0916b12f03021d` |
| `src/deliver.rs` | 199744 | `bd2a277bc58bc6a88bb97b03331f375f428e3390d415f09ff2d9ca4665a8715c` |
| `src/detect.rs` | 597250 | `8db837fa9951b5b553874ec164f0cce156a8e16a05b8dcdc989e65cf5eaf03db` |
| `src/doctor.rs` | 56956 | `196e10667c8c769637514a4619775af33c3f6c6b9f287a8a131ec7a60cd750e3` |
| `src/dpi_meta.rs` | 64575 | `51cb63c55554add9c2f92679d14504dd5eb4d762fd6c2b7d1034a00b911982ed` |
| `src/egress.rs` | 104333 | `d2fb78234ddb8ed0f7b64e5b9888fd7e9fdf4678b4ef6cd1015087ed0968eb71` |
| `src/enterprise_guard.rs` | 23000 | `74acc5a28615ba5846cf021cf82d69b296a9fadd565f04723ce08ec952ba91c1` |
| `src/events.rs` | 159986 | `fc2dcee46df198b3fe7bc9a94f50359401460660f7823e15f0360901d431e8a7` |
| `src/explain.rs` | 111063 | `98b18106d6fea998fdf52af0c7051e0c2623ea2d1e47c341db5362de5fe3a84b` |
| `src/fleet_context.rs` | 11236 | `96a14488a2a477ba95babd84bc64573168207ac76fbacb1d165a3ee5f974f4ec` |
| `src/guard.rs` | 33618 | `7f22597556f800f4daaba8d26dac29af102d183576b5744f6c730df22176cab0` |
| `src/health.rs` | 126101 | `d2216985ba1dbbf88392cdb4170db60c5074c8e15e35dd762c7748aa7c8590fb` |
| `src/heartbeat.rs` | 43285 | `44ed8914cb5d0bfc5cf0bf49c0ae7b8aeec2b5934a0b1ae3be5e0adcb8d96ee8` |
| `src/hmac.rs` | 14477 | `ca64b8a77e10442be96f4853186fee4ea55da3385e4345da5d6a453095bf0127` |
| `src/incident.rs` | 15452 | `23cb078561ae559920bfebe3b8bb626dd4a158794a236c98def232434c949e40` |
| `src/inventory.rs` | 30222 | `3eebebabfc240ea57c6c6204ec9a97593e8b7af583ff5c3d481040fed78917d7` |
| `src/ioc_engine.rs` | 31677 | `9c3caf35c59df3238b5c7f81295ae690a9c0e26c47f1cd9aafbdecf0c8764ef8` |
| `src/kernel_integrity.rs` | 55163 | `8d751c0d86729494021f814ffe20ab570bcf64616825684a999898f24ebd7664` |
| `src/lib.rs` | 1693 | `94c9b648e7c8e97df1f891da964efa49b368256212570728c515bc218063a6d8` |
| `src/lineage.rs` | 11974 | `8689e647667786be12d8f7e7e5fd45a111a3083e4904df1ec708414f70c77bbb` |
| `src/loader.rs` | 201278 | `807763ac317d88567e9d0df1b478a29f9c4d3aca8a0bf21ce2cf0d96c880e038` |
| `src/main.rs` | 293506 | `bd18271de37f32edc3da78970b78e9e87cd9b2bd15cb27a640f56e05511bea26` |
| `src/net_defense.rs` | 17287 | `d4a9d4e455a036c930aa39a2cf72eccee71d5ed3aa7e8c541a00415773f13133` |
| `src/net_sketch.rs` | 10573 | `16332e077934d3f75f61ac2311641aab682dc0996804eee7a0bada877de6249d` |
| `src/net_snap.rs` | 99315 | `e34bac52c26114e5ba777b327a34cc7b8e0c7646b9b5c75fb5903088762a9f01` |
| `src/net_vol.rs` | 46044 | `61a4b6a98743e7b8d90aaffafdae5e87117ab51b673407dee8916ebc4430bbd2` |
| `src/network_intel.rs` | 59492 | `7ad8f901b9b424c197659a53c3374be1ede9bb1c16044e2691c4a738177a51b4` |
| `src/persistence.rs` | 64801 | `1c43fd68c6acc461d76807a49749b2ef343dc2f6fbc50c6ae05525237e6d5fae` |
| `src/policy.rs` | 14845 | `a621122f54e645d7127e4ccee72e4f7b07fc00299ddbe201fcc4f9cea6de0605` |
| `src/process_identity.rs` | 38110 | `6edef783b1a2dd19ad30c89d9aa8856c4079ae5c625e662305380b21ab90fb3f` |
| `src/procscan.rs` | 71534 | `ad0a6b89f4cb774b653b486e31295505e35422a178a7e5bfd1f32c2ad35591af` |
| `src/quarantine.rs` | 54869 | `fc6d83a0179c3bbb5c3231c0772428d4713c9088e4c19c66f031694f6f98edf2` |
| `src/ransomware_defense.rs` | 30992 | `8eda0903a2f6b46d8154e2bff74e7f1b05546485df3e48ef8f674be541961b29` |
| `src/remote_control.rs` | 36897 | `1701f1abebfdba51fc92a16caf3380b3c5c09a989eb77fb08b838af3a142cf4e` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 76223 | `08c7c148367df55f0f1eac394bbb277decb8812d585ab9beee5698175d8bcdac` |
| `src/rootkit_defense.rs` | 16812 | `a189d597c8acd69d27250592226eb5df9ce2e5084152bd1d311004edbfd1e940` |
| `src/rule_engine.rs` | 16864 | `b98616b658f202ae96058aed385d3b6766deba36101ff1eb81c8c384c6c2ef60` |
| `src/safe_log.rs` | 20421 | `37b92281649241ac56a66df5fe1585a8ce75004a09c690ab5d7020d2509fd34f` |
| `src/secure_fs.rs` | 77793 | `c9fc88449354fee3f2ab20b4dc1ec2ad0348d5b45989bbe2fd921bb0ae531979` |
| `src/siem_export.rs` | 22607 | `d214cd9b9e13affd54526e37256b10ebd5987f2bfdf1415032239ee43cb467e8` |
| `src/socket_coverage.rs` | 42151 | `28e70d16c6370da23389aaf38f122fa51197a0c00cf8b98b3c01bf84fd0cd649` |
| `src/stage3_hardening.rs` | 41941 | `656255bf365d9308752e13cc38c503b349773afcd79974c0a152b4b17a6ffb62` |
| `src/taint.rs` | 21118 | `94161ab1593f8a59d51e31448c822bafa3b54961271728ead05a056544172363` |
| `src/telemetry.rs` | 54127 | `c0eabe03a2485c4d0bfcdedd050ee436f9b6d5e2ab6b3eb0ec18c7fd54fc39ed` |
| `src/threat_intel.rs` | 35553 | `f9a794362bc85d8bfa6cbaa6cdf722a4374d6414312a56f5b02edfefc9ec08be` |
| `src/tls.rs` | 54337 | `6b705ff4a429b4a520138f6cd77d93cb542c0413761afb2968240028495dd29f` |
| `src/wire_tap.rs` | 47871 | `586463fda3df0689a01717f44718e73df857b05ec6c1979566dd3761f09bccf9` |
| `src/xdp.rs` | 59744 | `6de4c1cedd23aabf2941da73ddbb5fa2d6dbb3b71b0122563928493e152d3e72` |

## Verification Commands

```bash
make bpf
python3 scripts/sync_provenance.py --binary target/release/warden
python3 scripts/check_doc_consistency.py
python3 scripts/check_release_security.py --binary target/release/warden
python3 scripts/check_version_consistency.py
python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden
```
