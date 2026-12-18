# Warden Build & Integrity Evidence Manifest (v18)

- **Generated (UTC)**: `2026-12-18T18:19:01Z`
- **Source Revision**: `a14a8edb0b93c89b5af133b5f3fc0f58470a1b94`
- **Rust modules (`src/*.rs`)**: `64`
- **Qualification Notice**: Current artifact digest `37e78c65593d…` (`warden`) (full SHA-256: `37e78c65593dc533d79e2b902e511a5a4024ea402af321250354ca40415a76fb`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.

## Core Build, Deployment, SBOM & eBPF Artifacts

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `Cargo.toml` | 1577 | `6e4667a9d53e752d6f762aeb39a368bbe2a60ada19b87c68da0e8469cb0c285b` |
| `Cargo.lock` | 16687 | `7daae23f5fda5fe095adffc3a5995bfe9734f103f4f28b614b73720f2d8c28ed` |
| `Makefile` | 11560 | `db719dcf1552bf5670bda150c00541766b010079b0987cfc52b99a1128b0259b` |
| `config/warden.toml` | 69072 | `d34c0d9b3163505c9294d3379161cf9b36c0003fdd63871e0f3944b774583ef2` |
| `scripts/install_wizard.sh` | 15896 | `fe9d5f3ac1881f70ce972db3cdd5b791dd8f9283be8e0e279cfbc97a7f1222ce` |
| `scripts/warden-tracefs-grant.sh` | 6829 | `a98ffdadff0870ee2b9cf7ebfb82c3986c41fb7cf6c054150d5fcdde44e4f140` |
| `systemd/warden.service` | 13658 | `49006daeccf4d82c966bac446a2d966e24e4339f0d720afae9ee98dd23898377` |
| `systemd/warden-tracefs.service` | 3573 | `1a082a0255e330a83e0b2f76eb53675edb2874e259ba39d0c2b8ec8ec6970452` |
| `systemd/warden-deadman@.service` | 3063 | `54ad82978f239a39f034d5527858c8cee9da61b85a12ebf08863a6062fd4aa75` |
| `systemd/warden.sysusers` | 152 | `ae37605e32ea37d1f935e5df76c3ff80839007a9b58a6252699cacd5fa386579` |
| `systemd/warden-xdp.conf.example` | 770 | `2c88fbbb59fb053a7d1692e1aa36cb2c92c1b0e75599e9db9751423fd6809809` |
| `systemd/warden-observe-minimal.conf.example` | 755 | `7b2bf71b94edc307e7f7d2b695173c0875db53eb303f46d85618c06e7cccbb30` |
| `bpf/warden.h` | 60570 | `219b2be9df0dd63264c7599b6f60492d67651cd02f899f09dcc15958302ba386` |
| `bpf/warden.bpf.c` | 218276 | `6d7b12561ab56b3c1feb71d7357693fa6a9180e66b9d5db37a2dce59bdbcdb24` |
| `bpf/warden.bpf.o` | 2311040 | `cd61c76ca4321a99b189c8249206a931a6ef5506c0742271c8a1b44a4e155787` |
| `bpf/.built-from` | 130 | `7fb98900731e3eb46012055e3a3277ca6572e40ae747df3b6f893d4cc9d6797e` |
| `docs/release/warden_beta2.spdx.json` | 69888 | `5120d83cbabf8ffd79c47bb4c8dc8e0f658786cd5076cddfa6eeae880e6da966` |
| `target/release/warden` | 9755520 | `37e78c65593dc533d79e2b902e511a5a4024ea402af321250354ca40415a76fb` |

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
| `src/cis_audit.rs` | 36379 | `35a2bf84829ff542f571c0401d4096201e4dbfb0f3aeedd96fe2c4b11a7c2372` |
| `src/cloud_ai_defense.rs` | 23835 | `3d426568849b4afee7e06000105caba2b9a1cce43ce591751b91bcf0b06f3308` |
| `src/cloud_sync.rs` | 267554 | `20c8267a213f5281747a482e8df4ef4ef964885d46fea11dc7eb2857f7122e0d` |
| `src/config.rs` | 284769 | `72033fcc704e4572ca4409a9a9ecd736ec2274522ac8eb04a2e7c8f5d22ab2b1` |
| `src/config_engine.rs` | 78847 | `0e22bec7422aa329895469f1ed9489ad136c4de46f794eeac6376743597db3ad` |
| `src/containment.rs` | 43667 | `ba9f3289b7a41d9ac3c10f5d7d517a74e45ff633f895b5b5f4c3470eff5fee20` |
| `src/coverage_upgrade.rs` | 40539 | `0abd840f49c10c6d91dc2fe360909e4da7590c158026b2969e05fc1d1d828911` |
| `src/deliver.rs` | 207205 | `6d8b4f42896d1e09d88cf382649e5549c44d6498e1de334c133a7e3ea5296f56` |
| `src/detect.rs` | 628330 | `6b16b9edec774a2cce0091dfca3f23443a996579537d1813f460412efed07947` |
| `src/doctor.rs` | 58407 | `7fd7c2d0051629d0d6a7b82a4f562e4d3eeb34d569f4b9795bcf00cf646ec1e1` |
| `src/dpi_meta.rs` | 71790 | `e90653213bfdecf43a98ca0121253171815ad217e209d120ba6ab4b76d2876c9` |
| `src/egress.rs` | 107793 | `6b0c0be2cd62c59cd69168c3d338595f7e7aa6a5a5f05e8d10c179a19a2e9e20` |
| `src/enterprise_guard.rs` | 23685 | `9043a878a3d5253e642424a2bbf75c415029e75bd1a6f0186778337bbe6b6360` |
| `src/events.rs` | 162579 | `1c8b3c442c814fc8fb2398c6330e907c11e79962d3b3214450cd526df5bfeb11` |
| `src/explain.rs` | 111513 | `1487f8d9dcd857d4256c852a6f6453f43fc3a4c787193392d8d40051a9363b71` |
| `src/fleet_context.rs` | 11236 | `96a14488a2a477ba95babd84bc64573168207ac76fbacb1d165a3ee5f974f4ec` |
| `src/guard.rs` | 48343 | `859095520efd6201dc144d82bab4bf1c032c89fd5c226b3dbf322e7c6f4b329a` |
| `src/health.rs` | 126101 | `d2216985ba1dbbf88392cdb4170db60c5074c8e15e35dd762c7748aa7c8590fb` |
| `src/heartbeat.rs` | 44211 | `e75e79d780859ec026684e2e72cfb992a85584f13903f417b32846ca37121887` |
| `src/hmac.rs` | 14477 | `ca64b8a77e10442be96f4853186fee4ea55da3385e4345da5d6a453095bf0127` |
| `src/incident.rs` | 16264 | `538496e5540fdf88a46e2a411eb8eaab264f02356033634751e066cc1d0f7705` |
| `src/inventory.rs` | 30257 | `b806d92c98cf731de8a0c5c73f6ddfe3f5c93c23030b83c084eaaadab9fcd769` |
| `src/ioc_engine.rs` | 34500 | `417515f8d2fd2449a674e5c615565debbff34afc6a4fe3b5e5812ec7b36fe568` |
| `src/kernel_integrity.rs` | 57749 | `a677c1bf069d3a4ce701695a37b30f36a8307f8b201d9e81cb06512fc81682bc` |
| `src/lib.rs` | 1712 | `2c7474800f9f0d43dfc21665ab39e0c0de1ce307655ad382ecd7112f283c3ef8` |
| `src/lineage.rs` | 11974 | `8689e647667786be12d8f7e7e5fd45a111a3083e4904df1ec708414f70c77bbb` |
| `src/loader.rs` | 235356 | `9303ad6f9d9c0d628cd004cbabb9e169bf34d5e5c89ae9d0cd1536d3874cc027` |
| `src/main.rs` | 317610 | `3532a3115cc1c79df7773177e57ca43974929286cb8d4a2dc94cd6df84d8c37e` |
| `src/net_canon.rs` | 2071 | `6a17d2affa1421e4ef04723e2efbe6d51e992003e8a57624db21c5c4f6b84902` |
| `src/net_defense.rs` | 17200 | `c729cebdb0a57997e9c43358c03b8bd4c76675c5b47f111a438e0aba1a194772` |
| `src/net_sketch.rs` | 10573 | `16332e077934d3f75f61ac2311641aab682dc0996804eee7a0bada877de6249d` |
| `src/net_snap.rs` | 99315 | `e34bac52c26114e5ba777b327a34cc7b8e0c7646b9b5c75fb5903088762a9f01` |
| `src/net_vol.rs` | 46044 | `bca8ba3ce288b42f7de25dd5ac667911353881435473a0768e48b95225614f19` |
| `src/network_intel.rs` | 59492 | `7ad8f901b9b424c197659a53c3374be1ede9bb1c16044e2691c4a738177a51b4` |
| `src/persistence.rs` | 66164 | `e4697ee41a28800f6ac00b9c18f56e8378b29855b3455fd9d07263e54c2386dd` |
| `src/policy.rs` | 14869 | `684091f6d437dab468512bfa7bbeec9974d8c9b5923b0b2f3e4cfaaffb9bc30d` |
| `src/process_identity.rs` | 39304 | `85a51a54bee949dcbb9ab2a68f1ba886ba7448dceb5fab209140ca501f9c1856` |
| `src/procscan.rs` | 71884 | `c2ec433b812b4496ebe8b5a9380526cd35bc64271828de250f699b9b8d27567e` |
| `src/quarantine.rs` | 56424 | `1e5dd53860816ec04020ff81ac7447847366a92c66ee220a3c8cc7ace5504f62` |
| `src/ransomware_defense.rs` | 31461 | `8064a240797fd29d7627d1723349b54ff84f394ffaeb86e3d588d6a643038432` |
| `src/remote_control.rs` | 38810 | `2a2fe91a6f3778c2cc7370ebd0c1e2875c8d7e68802e5c371e98a87c8bfae213` |
| `src/resources.rs` | 16087 | `8cca29952feb48a1fd2527c653fcde835033cceb3413cc72ba5f25c3e38dc95e` |
| `src/respond.rs` | 76386 | `ef1a4852a83f2097d39dbc09b5b09fe827d90808d441fb3531a7d053f41242a1` |
| `src/rootkit_defense.rs` | 17064 | `1e31948a6584b18fbf13c2300342fd5348ba3dc38c3763fb2a3f2c04dace6267` |
| `src/rule_engine.rs` | 16864 | `b98616b658f202ae96058aed385d3b6766deba36101ff1eb81c8c384c6c2ef60` |
| `src/safe_log.rs` | 20421 | `37b92281649241ac56a66df5fe1585a8ce75004a09c690ab5d7020d2509fd34f` |
| `src/secure_fs.rs` | 79790 | `70a5aab743481efc266b96c8eb74ac0cc06405175f2031cf738c439a25f4dee4` |
| `src/siem_export.rs` | 24979 | `1db4a21c6d578ba0674a94483f59f317c953b4d5c0061d712c17e3a8ac039da4` |
| `src/socket_coverage.rs` | 42323 | `a91d8482b82d6b943b8777275b65b64c4eb32044033f68b4a985b9930839d5dd` |
| `src/stage3_hardening.rs` | 44189 | `113fda3b3df8de080032e3ae0adbf2ad3d1e1d8b26e0a7ab589e71b5b7583468` |
| `src/taint.rs` | 22376 | `250017f7168cd2e5a138e51dcb3b3bd2bdd5ca6aee1fd3609dd4e4f5f06476d3` |
| `src/telemetry.rs` | 54127 | `c0eabe03a2485c4d0bfcdedd050ee436f9b6d5e2ab6b3eb0ec18c7fd54fc39ed` |
| `src/threat_intel.rs` | 35553 | `f9a794362bc85d8bfa6cbaa6cdf722a4374d6414312a56f5b02edfefc9ec08be` |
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
