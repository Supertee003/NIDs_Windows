@echo off
rem NEUTRALIZED 2026-12-17 (Phase1/WS2b): the original launcher is preserved at
rem freeze\monitor-launch.cmd.original (hash-anchored in freeze\evidence-manifest-T0.sha256).
rem This window e5-soak-20261215 is contractually closed-out (guard-latched);
rem no further checks may be written into it. Original text:
rem   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "D:\NIDs_Windows\tools\soak_window_monitor.ps1" -Start "2026-12-15T16:34:00" -Baseline "D:\NIDs_Windows\admin-evidence\e5-soak-20261215\soak.baseline.json" -OutDir "D:\NIDs_Windows\admin-evidence\e5-soak-20261215" -Hours 24 -LossBudget 0 -ShedBudget 0 -IntervalMinutes 20
echo [monitor-launch] NEUTRALIZED - window e5-soak-20261215 closed-out; no check written
echo %date% %time% monitor-launch invoked (NEUTRALIZED - no action) >> neutralized-fires.log
