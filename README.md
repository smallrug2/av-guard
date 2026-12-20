# av_guard

Cross-platform antivirus / protection status checker for Windows, macOS, and Linux.
Read-only — it reports protection status, it does not change settings or delete files.

By smallrug2.

## Use
python3 av_guard.py
python3 av_guard.py --json
python3 av_guard.py --version

## What it checks
- Windows: Microsoft Defender antivirus + real-time protection, firewall profiles
- macOS: Gatekeeper, XProtect install history, application firewall
- Linux: ClamAV presence, ufw firewall status

## Stay safe
Keep your antivirus and operating system updated, keep the firewall on, use unique passwords + MFA, and never run "fix" scripts pasted from strangers in issue comments or DMs.
