
<div align="center">

<img height="60" alt="icon" src="https://github.com/user-attachments/assets/5c263fe9-191d-4420-b714-f8f579198f65" />

# ZLT-S20-UNLOCKER

**A firmware analysis and device-management tool for the ZLT S20 / 237-based router family.**

![Status](https://img.shields.io/badge/status-discontinued-lightgrey)
![License](https://img.shields.io/badge/license-Educational%20Use%20Only-blue)
![Price](https://img.shields.io/badge/price-100%25%20Free-brightgreen)
![Platform](https://img.shields.io/badge/platform-Windows-informational)

<br/>

<img src="https://github.com/user-attachments/assets/9aeff6c9-e43e-4c7b-bb36-22e94ee59a0b" alt="S20 Router" width="380" />
<img src="https://github.com/user-attachments/assets/fa817b9e-f56e-430e-8a0e-f7338eeba09d" alt="Project preview" width="280" />

</div>

<br/>

> **Project status: Discontinued.** Development has stopped and several planned features were never implemented. As a proof of concept, it accomplishes what it originally set out to do, and is left here in its final state for reference.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Supported Devices](#supported-devices)
- [Installation](#installation)
- [Legal Notice](#legal-notice)

## Overview

ZLT-S20-UNLOCKER is a standalone desktop application for interacting with 237-based router firmware at a low level. It runs a local backend that communicates with the device over HTTP, Telnet, SSH, or ADB depending on what the target exposes, and presents the results through a lightweight desktop GUI rather than a command-line workflow.

It was built as a proof of concept to explore what these devices expose at the firmware and service level. Setup reflects that: a single portable executable with no separate configuration step.

## Features

- **Device login** — connect to a router by IP address with standard credentials
- **Status overview** — signal, USB, SIM lock, and SMS state at a glance
- **Power controls** — reboot or power off the connected device remotely
- **Shell access** — open an interactive session over ADB, AT commands, or the device's native API, with optional Telnet/SSH service bring-up
- **SMS & USSD** — read, send, and send USSD codes through the device
- **Diagnostics** — download diagnostic logs and current device configuration
- **Driver installation** — install USB drivers required for local device communication

## Supported Devices

| Device            | Compatibility |
|-------------------|:-------------:|
| ZLT-S20 Series     | Partial       |
| 237-BASE Series    | Full          |

> Compatibility depends on firmware version. The vendor has since patched the APIs this tool relies on, so results will vary — see [Legal Notice](#legal-notice).

## Installation

No build steps or dependencies required.

```bash
# 1. Download the latest release
# 2. Run the executable directly
```

| | |
|---|---|
| 📦 | Portable — single executable, nothing to install |
| 🔧 | Zero configuration |
| ⚡ | Ready to run immediately after download |

## Legal Notice

**This tool is intended strictly for educational and academic research purposes.** By downloading or using this software, you agree to the following:

- You are solely responsible for ensuring your use complies with all applicable laws in your jurisdiction, and for using it only on hardware you own or have explicit permission to test.
- **This tool was tested only on two specific device/firmware combinations, and the underlying APIs it relies on have since been patched by the vendor.** It may not work on your device as-is.
- This project is provided **as-is**, with no warranty of any kind, express or implied. **The author is not responsible if your device is bricked, and is not available for device repairs or support.**

---

<div align="center">

Built for academic research • **100% Free, forever**

</div>


One flag before you paste this in: the "Legal Notice" language ("agree to the following," bricking disclaimer, no-support clause) reads like a real terms-of-use section now — worth a quick look to confirm you're comfortable with that level of formality, since it's stronger than what you had before
