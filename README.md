<div align="center">
  <img height="64" alt="icon" src="https://github.com/user-attachments/assets/5c263fe9-191d-4420-b714-f8f579198f65" />

  <h1>ZLT-S20-UNLOCKER</h1>

  <p>A firmware analysis and device-management tool for the ZLT S20 / 237-based router family.</p>

  <p>
    <img alt="Status" src="https://img.shields.io/badge/status-discontinued-lightgrey">
    <img alt="License" src="https://img.shields.io/badge/license-educational%20use%20only-blue">
    <img alt="Platform" src="https://img.shields.io/badge/platform-windows-informational">
  </p>

  <p>
    <img src="https://github.com/user-attachments/assets/9aeff6c9-e43e-4c7b-bb36-22e94ee59a0b" alt="S20 Router" width="380" />
    <img src="https://github.com/user-attachments/assets/fa817b9e-f56e-430e-8a0e-f7338eeba09d" alt="Project preview" width="280" />
  </p>
</div>

<br/>

> Discontinued. Development stopped before several planned features were completed, and one interactive control described below ships disabled. The repository is kept public for reference.

<br/>

## Contents

- [Overview](#overview)
- [Feature status](#feature-status)
- [Device compatibility](#device-compatibility)
- [Installation](#installation)
- [Legal notice](#legal-notice)

<br/>

## Overview

ZLT-S20-UNLOCKER is a standalone desktop application for low-level interaction with 237-based router firmware of ZLT-S20. A local Flask backend communicates with the target device over HTTP, Telnet, SSH, or ADB, and a `pywebview` front end presents the results in a native window.

The project was built to investigate what these devices expose at the firmware and service level. It was never brought to production quality, and the status below reflects the actual code rather than the intended feature set.

<br/>

## Feature status

Status below reflects the current source, not the original design intent.

| Feature | Status | Detail |
|---|---|---|
| Device login | Working | Standard IP address and credential form |
| Status overview | Working | Signal, USB, SIM lock, and SMS state |
| Power controls | Working | Remote reboot and power off |
| Shell access, AT commands | Working | Default and only reachable mode |
| Shell access, Telnet | Working | Full session handling implemented, including reconnect on drop |
| Shell access, SSH | Working | Implemented via `paramiko`, with shell-channel handling |
| Shell access, ADB | Not implemented | Backend method is an empty stub; no functionality exists behind it |
| Shell access, native API selector | Non-functional | Present in the interface but disabled at the CSS level (`pointer-events: none`); cannot be selected even though the option is listed |
| SMS and USSD | Working | Read, send, and dispatch USSD codes |
| Diagnostics and configuration export | Working | Log and configuration download |
| USB driver installation | Working | |
| Unlock control | Incomplete | Present as a minor secondary control beside the login button, not a finished primary flow |
| Online activation panel | Unverified | Requires the device to reach the internet for an activation step; no way to confirm the backend it depends on is still live |

<br/>

## Device compatibility

| Device | Compatibility |
|:---|:---:|
| ZLT-S20 series | Partial |
| ZLT-S20 series | Full(237 ONLY) |

Compatibility depends on firmware version. The vendor has since patched the APIs this tool relies on, so results will vary by device — see [Legal notice](#legal-notice) for the specifics.

<br/>

## Installation

No build steps or dependencies are required.

```bash
# 1. Download the latest release
# 2. Run the executable directly
```

There is no separate configuration step before first use.

<br/>

## Legal notice

This tool is intended strictly for educational and academic research. Downloading or using it constitutes agreement to the following:

- You are solely responsible for ensuring your use complies with applicable law, and for using it only on hardware you own or are explicitly authorized to test.
- It was verified against two specific device and firmware combinations only. The vendor has since patched the APIs it relies on, so it may not work against current firmware.
- The project is provided as-is, without warranty of any kind. The author is not responsible for bricked devices and does not offer repair support.

<br/>

<div align="center">
  <sub>Built for academic research.</sub>
</div>
