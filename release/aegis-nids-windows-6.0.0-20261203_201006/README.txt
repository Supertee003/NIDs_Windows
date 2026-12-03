AEGIS NIDS Production Bundle
Version: 6.0.0
Platform: Windows x86_64

Install (elevated PowerShell):
  powershell -ExecutionPolicy Bypass -File .\scripts\install_aegis.ps1 -BundleRoot .

Verify (read-only):
  powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1 -BundleRoot .

Uninstall (elevated; configs preserved):
  powershell -ExecutionPolicy Bypass -File .\scripts\install_aegis.ps1 -Uninstall

Rollback:
  powershell -ExecutionPolicy Bypass -File .\scripts\install_aegis.ps1 -BundleRoot . -Rollback
