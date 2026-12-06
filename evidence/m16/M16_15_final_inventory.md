# WARDEN MISSION 16 — Final Worktree and File Inventory

captured=2026-11-23T15:47:35Z

## Authority
head=8c813d5910c4c705ea4131baa8aeb922bd1d3e85
branch=main
worktree_paths=202
diff_check_exit=0

## M16-attributable paths (short status)
 M .github/workflows/ci.yml
 M Warden/DESIGN.md
 M Warden/Makefile
 M Warden/README.md
 M Warden/config/warden.toml
 M Warden/docs/security/warden_coverage_matrix.md
 M Warden/docs/security/warden_phase7_egress_enforcement.md
 M Warden/scripts/LIVE_VALIDATION.md
 M Warden/src/c2.rs
 M Warden/src/config.rs
 M Warden/src/doctor.rs
 M Warden/src/main.rs
 M docs/security/warden_coverage_matrix.md
 M docs/security/warden_phase7_egress_enforcement.md
?? Warden/docs/security/WARDEN_MISSION_16_FINAL_REPORT.md
?? Warden/docs/security/WARDEN_MISSION_16_OPERATOR_GUIDE.md
?? Warden/docs/security/warden_threat_model.md
?? Warden/evidence/m16/
?? Warden/scripts/install_wizard.sh
?? Warden/scripts/tests/test_config_engine_cli.sh
?? Warden/scripts/tests/test_install_wizard.sh
?? Warden/src/config_engine.rs

## M16 evidence files
M16_00_branch.txt
M16_00_diff_check.txt
M16_00_head.txt
M16_00_initial_git_status.txt
M16_01_baseline_cargo_test.txt
M16_01_baseline_clippy.txt
M16_01_baseline_fmt.txt
M16_01_final_mission_work_matrix.md
M16_02_architecture_security_baseline.md
M16_03_clippy_after_engine.txt
M16_03_config_engine_tests.txt
M16_04_baseline.txt
M16_04_check_strict.txt
M16_04_config_plan.json
M16_04_config_validate.txt
M16_04_drift_changed.json
M16_04_drift_unchanged.json
M16_04_migrate.txt
M16_04_profile_balanced.toml
M16_04_profile_list.json
M16_04_rollback_refusal.txt
M16_04_self_test_safe_copy.txt
M16_04_self_test.txt
M16_05_cli_regression.txt
M16_05_installer_regression.txt
M16_05_install_wizard_idempotent.txt
M16_05_install_wizard_initial_root_refusal.txt
M16_05_install_wizard_unattended.txt
M16_05_install_wizard_uninstall.txt
M16_06_fmt_fixed.txt
M16_06_interim_check.txt
M16_06_interim_clippy.txt
M16_06_interim_fmt.txt
M16_06_vm_baseline.txt
M16_07_source_transfer.txt
M16_07_vm_release_build.txt
M16_08_vm_cli_checks.txt
M16_09_vm_privileged_live_validation.txt
M16_10_vm_cleanup_and_privileged_validation.txt
M16_11_vm_performance_measurement.txt
M16_12_vm_performance_ring_metrics.txt
M16_13_final_gate_initial_mirror_drift.txt
M16_13_final_gate_path_error.md
M16_13_final_gate.txt
M16_14_evidence_index.md
M16_15_final_inventory.md

## Full worktree status (preserved unrelated work included)
 M .github/workflows/ci.yml
 M Backend/README/CHANGES.md
 M Backend/accounts/forms.py
 M Backend/accounts/models.py
 M Backend/accounts/services/device_service.py
 M Backend/accounts/services/mfa.py
 M Backend/accounts/tasks.py
 M Backend/accounts/views.py
 M Backend/accounts/views_mfa.py
 M Backend/api_module/tests.py
 M Backend/panel/settings.py
 M Backend/panel/urls.py
 M Backend/panel_module/serializers/__init__.py
 M Backend/panel_module/serializers/devices.py
 M Backend/panel_module/serializers/security.py
 M Backend/panel_module/tests.py
 M Backend/panel_module/views.py
 M Backend/panel_module/views_devices.py
 M Backend/panel_module/views_security.py
 M Backend/pytest.ini
 M Backend/requirements.txt
 M Backend/security_module/nonce_service.py
 M Backend/security_module/tests/test_nonce_service.py
 M Backend/security_module/views.py
 M Backend/sentinel/api.py
 M Backend/sentinel/behaviour/embeddings.py
 M Backend/sentinel/behaviour/features.py
 M Backend/sentinel/behaviour/pending.py
 M Backend/sentinel/ingest.py
 M Backend/sentinel/models.py
 M Backend/sentinel/observation.py
 M Backend/sentinel/pointer/models.py
 M Backend/sentinel/tests/test_adversary.py
 M Backend/sentinel/tests/test_adversary_wiring.py
 M Backend/sentinel/tests/test_features.py
 M Backend/sentinel/tests/test_host_ingest.py
 M Backend/sentinel/tests/test_killchain.py
 M Backend/sentinel/tests/test_zeroday_wiring.py
 M Backend/sentinel/views.py
 M Backend/sentinel_sdk/auth.py
 M Backend/sentinel_sdk/errors.py
 M Backend/verification_module/models.py
 M Backend/verification_module/tests.py
 M Backend/verification_module/views.py
 M Backend/wallet_module/api/v1/views.py
 M Backend/wallet_module/models/__init__.py
 M Backend/wallet_module/models/types.py
 M Backend/wallet_module/models/wallet.py
 M Backend/wallet_module/models/wallet_address.py
 M Backend/wallet_module/services/billing/wallet_pay.py
 M Backend/wallet_module/services/blockchain/plugins/solana_plugin.py
 M Backend/wallet_module/services/blockchain/plugins/ton_plugin.py
 M Backend/wallet_module/services/blockchain/plugins/xrp_plugin.py
 M Backend/wallet_module/services/hd_wallet/address.py
 M Backend/wallet_module/services/hd_wallet/manager.py
 M Backend/wallet_module/services/price/price_service.py
 M Backend/wallet_module/services/reconcile/runner.py
 M Backend/wallet_module/services/saga/orchestrator.py
 M Backend/wallet_module/services/vault/seed_storage.py
 M Backend/wallet_module/services/wallet/__init__.py
 M Backend/wallet_module/services/wallet/service.py
 M Backend/wallet_module/services/wallet/transaction_manager.py
 M Backend/wallet_module/services/wallet/types.py
 M Backend/wallet_module/tests/test.py
 M Backend/wallet_module/tests/test_audit_fixes.py
 M Backend/wallet_module/tests/test_billing_wallet_pay.py
 M Backend/wallet_module/tests/test_deposit_credit_integrity.py
 M Backend/wallet_module/tests/test_deposit_scan_cursor.py
 M Backend/wallet_module/tests/test_fee_estimation_fail_closed.py
 M Backend/wallet_module/tests/test_ledger_lock_order.py
 M Backend/wallet_module/tests/test_transaction_export.py
 M EVALUATION-AND-FIXES.md
 M Frontend/src/App.tsx
 M Frontend/src/components/SignupUsername.tsx
 M Frontend/src/components/TermsOfService.tsx
 M Frontend/src/components/header/UserDropdown.tsx
 M Frontend/src/hooks/useAutoVisitorId.ts
 M Frontend/src/hooks/useVisitorId.ts
 M Frontend/src/i18n/locales/en/common.json
 M Frontend/src/i18n/locales/fa/common.json
 M Frontend/src/layout/AppLayout.tsx
 M Frontend/src/layout/CFSidebar.tsx
 M Frontend/src/layout/navigation.ts
 M Frontend/src/marketing/components/Nav.tsx
 M Frontend/src/marketing/pages/LandingPage.tsx
 M Frontend/src/pages/Panel/Tokens/CreateTokenModal.tsx
 M Frontend/src/pages/Panel/Tokens/constants.ts
 M Frontend/src/pages/UserProfiles.tsx
 M Frontend/src/pages/Wallet/DepositPage.tsx
 M Frontend/src/pages/Wallet/TransactionsPage.tsx
 M Frontend/src/pages/Wallet/TransferPage.tsx
 M Frontend/src/pages/Wallet/WithdrawPage.tsx
 M Frontend/src/pages/Wallet/index.tsx
 M Frontend/src/pages/Wallet/pro.tsx
 M Frontend/src/pages/Wallet/walletTheme.ts
 M Frontend/src/services/nonceService.ts
 M Frontend/src/services/transactionService.ts
 M Frontend/src/types/nonce.types.ts
 M Frontend/src/utils/errors.test.ts
 M Frontend/src/utils/errors.ts
 D HumanityProof/app.zip
 M Warden/DESIGN.md
 M Warden/Makefile
 M Warden/README.md
 M Warden/SECURITY.md
 M Warden/bpf/.built-from
 M Warden/bpf/warden.bpf.c
 M Warden/bpf/warden.bpf.o
 M Warden/bpf/warden.h
 M Warden/config/warden.toml
 M Warden/docs/security/warden_coverage_matrix.md
 M Warden/docs/security/warden_phase7_egress_enforcement.md
 M Warden/scripts/LIVE_VALIDATION.md
 M Warden/src/bridge.rs
 M Warden/src/c2.rs
 M Warden/src/config.rs
 M Warden/src/deliver.rs
 M Warden/src/detect.rs
 M Warden/src/doctor.rs
 M Warden/src/health.rs
 M Warden/src/loader.rs
 M Warden/src/main.rs
 M Warden/src/net_vol.rs
 M Warden/src/respond.rs
 M Warden/src/telemetry.rs
 M Warden/tests/capability_matrix.rs
 M Warden/tests/embedded_object_is_the_shipped_object.rs
 M Warden/tests/net_volume_abi.rs
 M Warden/tests/network_coverage_matrix.rs
 M docs/security/warden_coverage_matrix.md
 M docs/security/warden_phase7_egress_enforcement.md
 M nonce_service/src/lib.rs
?? Backend/accounts/management/
?? Backend/accounts/middleware.py
?? Backend/accounts/migrations/0007_devicemodel_server_id.py
?? Backend/accounts/services/device_identity.py
?? Backend/accounts/tests/test_device_identity.py
?? Backend/accounts/tests/test_registration_errors.py
?? Backend/verification_module/migrations/0001_initial.py
?? Backend/verification_module/services.py
?? Backend/verification_module/urls.py
?? Backend/wallet_module/api/v1/wallet_management_mixin.py
?? Backend/wallet_module/api/v1/wallet_management_serializers.py
?? Backend/wallet_module/api/v1/wallet_selection.py
?? Backend/wallet_module/management/commands/wallet_migration_audit.py
?? Backend/wallet_module/management/commands/wallet_recovery_cases.py
?? Backend/wallet_module/migrations/0040_multi_wallet_core.py
?? Backend/wallet_module/migrations/0041_rg06_transaction_attempt.py
?? Backend/wallet_module/models/transaction_attempt.py
?? Backend/wallet_module/models/wallet_key_reference.py
?? Backend/wallet_module/services/billing/wallet_quota.py
?? Backend/wallet_module/services/reconcile/_json.py
?? Backend/wallet_module/services/reconcile/attempt_worker.py
?? Backend/wallet_module/services/reconcile/chain_policy.py
?? Backend/wallet_module/services/reconcile/legacy_recovery.py
?? Backend/wallet_module/services/reconcile/operator_recovery.py
?? Backend/wallet_module/services/reconcile/settlement_actions.py
?? Backend/wallet_module/services/wallet/failure_taxonomy.py
?? Backend/wallet_module/services/wallet/lifecycle.py
?? Backend/wallet_module/services/wallet/selection.py
?? Backend/wallet_module/tests/test_frozen_wallet_api.py
?? Backend/wallet_module/tests/test_implicit_provisioning.py
?? Backend/wallet_module/tests/test_multi_wallet_core.py
?? Backend/wallet_module/tests/test_multi_wallet_migration.py
?? Backend/wallet_module/tests/test_multi_wallet_money_path_selection.py
?? Backend/wallet_module/tests/test_price_cache_only.py
?? Backend/wallet_module/tests/test_rg05_critical_remediation.py
?? Backend/wallet_module/tests/test_rg06_settlement_reconciliation.py
?? Backend/wallet_module/tests/test_vault_storage_ref_path.py
?? Backend/wallet_module/tests/test_verified_derivations.py
?? Backend/wallet_module/tests/test_wallet_lifecycle.py
?? Backend/wallet_module/tests/test_wallet_management_api.py
?? Backend/wallet_module/tests/test_wallet_migration_audit.py
?? Backend/wallet_module/tests/test_wallet_selection.py
?? Frontend/src/components/wallet/MultiWalletPanel.tsx
?? Frontend/src/components/wallet/PhraseGrid.tsx
?? Frontend/src/components/wallet/WalletAvatar.tsx
?? Frontend/src/components/wallet/WalletMotion.tsx
?? Frontend/src/components/wallet/WalletSetup.tsx
?? Frontend/src/components/wallet/WalletSwitcher.tsx
?? Frontend/src/components/wallet/walletMotion.ts
?? Frontend/src/components/wallet/walletUi.ts
?? Frontend/src/marketing/components/Nav.test.tsx
?? Frontend/src/pages/Profile/
?? Frontend/src/pages/Wallet/WalletGate.tsx
?? Frontend/src/services/emailVerificationService.ts
?? Frontend/src/services/nonceService.test.ts
?? Frontend/src/services/walletGate.ts
?? Frontend/src/services/walletService.ts
?? Warden/docs/security/WARDEN_MISSION_15_FINAL_REPORT.md
?? Warden/docs/security/WARDEN_MISSION_16_FINAL_REPORT.md
?? Warden/docs/security/WARDEN_MISSION_16_OPERATOR_GUIDE.md
?? Warden/docs/security/WARDEN_NEXT_GEN_FINAL_REPORT.md
?? Warden/docs/security/warden_threat_model.md
?? Warden/evidence/
?? Warden/scripts/install_wizard.sh
?? Warden/scripts/tests/
?? Warden/src/btf_compat.rs
?? Warden/src/config_engine.rs
?? Warden/warden.zip
?? docs/wallet/
?? ml_lab/

## Artifact integrity
5e0508c09746ff3e96234fca65a5cc658efc3c8c266e1006ef0c720bbf0e7e4a  /home/anonymous/Desktop/Project/Warden/bpf/warden.bpf.o
1243776 /home/anonymous/Desktop/Project/Warden/bpf/warden.bpf.o

## Git operations statement
No commit, push, tag, publish, reset, clean, destructive checkout or history rewrite was performed in M16.
HEAD remains the baseline commit; the existing tag list below was not created or moved by M16.
w-r4-closed-d45097d
