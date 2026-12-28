# Laptop Hosting Checklist (Windows + Docker Desktop / WSL2)

Detected environment: **Windows** with **Docker Desktop (WSL2 backend)**.  
Follow this checklist before and during the 36-hour CTF window.

---

## 1. Power & Stability (Keep Laptop Awake for 36 Hours)
- [ ] **Keep the charger plugged in** for the entire event (do not run on battery).
- [ ] **Set Power Plan to High Performance** (or Best Performance in Windows Settings -> System -> Power & battery).
- [ ] **Disable Sleep and Hibernate on AC power**:
  Run in an elevated PowerShell (`Run as Administrator`):
  ```powershell
  powercfg /change standby-timeout-ac 0
  powercfg /change hibernate-timeout-ac 0
  powercfg /change monitor-timeout-ac 15
  ```
- [ ] **Disable lid-close sleep (if closing the lid)**:
  Control Panel -> Power Options -> *Choose what closing the lid does* -> *When I close the lid (Plugged in)* -> **Do nothing**.
  *(Recommended: leave the lid slightly open for cooling on an HP Victus).*

## 2. Pause Windows Updates
- [ ] Open **Settings -> Windows Update -> Pause updates** and pause for **1 week** (covers the 36-hour event so Windows will not auto-reboot).

## 3. Network Connection
- [ ] **Prefer Ethernet over Wi-Fi** for lower latency, zero Wi-Fi power-saving drops, and stable 800-player concurrency.
- [ ] If you must use Wi-Fi, disable adapter power saving in Device Manager -> Network Adapters -> Properties -> Power Management -> uncheck *Allow the computer to turn off this device to save power*.

## 4. Windows Defender Firewall (Inbound TCP on Port 1337)
Allow inbound TCP on `PORT` (`1337` by default) **only for the active network profile** (typically `Private` on a trusted LAN/college event VLAN — **do not** open `Public` unless you specifically know your event network is classified as Public).

1. Check your active network profile:
   ```powershell
   Get-NetConnectionProfile
   ```
2. Add the firewall rule for that profile only (example for `Private`, run as Administrator):
   ```powershell
   New-NetFirewallRule -DisplayName "Relay CTF (TCP 1337)" `
     -Direction Inbound -Protocol TCP -LocalPort 1337 `
     -Action Allow -Profile Private
   ```
3. After the event, remove the rule:
   ```powershell
   Remove-NetFirewallRule -DisplayName "Relay CTF (TCP 1337)"
   ```

## 5. Finding Your Local IP & Testing from Another Device
1. Find your laptop's LAN IPv4 address:
   ```powershell
   ipconfig
   ```
   Look for the **IPv4 Address** under your Ethernet (or Wi-Fi) adapter (e.g., `192.168.1.50` or `10.x.x.x`).
2. Test from **another device on the same network**:
   - From another Windows machine:
     ```powershell
     Test-NetConnection <YOUR_LAPTOP_IP> -Port 1337
     ```
   - From Linux/macOS:
     ```bash
     nc <YOUR_LAPTOP_IP> 1337
     ```
   You should immediately see the `=== RELAY ===` banner.
3. **Wider Internet / Campus Reachability:**
   - Reaching your laptop from outside your local subnet or from the wider internet depends on the **router, NAT, and college/event network policies**.
   - **Confirm with the CTF organizers** how players will route to your laptop (e.g., event VPN, campus VLAN, or organizer port-forward/reverse tunnel).
   - **Do NOT change router settings or open ports to the internet yourself.**

## 6. Security Hygiene During the Event
- [ ] **Do not run anything sensitive on the laptop** during the 36-hour event (close personal browsers, banking/email sessions, SSH keys/password managers, and work projects).
- [ ] Ensure `.env` (which holds the real `FLAG`) is never committed or shared.

## 7. Day-to-Day Container Operations
Run all commands from the `relay/` directory:

- **Start the service:**
  ```powershell
  docker compose up -d --build
  ```
- **Read live logs:**
  ```powershell
  docker compose logs -f
  ```
- **Restart the container:**
  ```powershell
  docker compose restart
  ```
- **Rotate the flag:**
  1. Edit `.env` and update `FLAG=CTF{new_flag_here}`.
  2. Recreate the container so it picks up the new `.env`:
     ```powershell
     docker compose up -d --force-recreate
     ```
- **Stop and clean up after the event:**
  ```powershell
  docker compose down
  ```
