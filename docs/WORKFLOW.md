# Investigation workflow

How a Redacted examination runs from start to finish. Items marked *(v0.x)* are planned and not yet built.

## Before you start

1. Get written authorisation to examine the machine and assign a case number.
2. Prepare the Redacted USB stick (or the ISO for iDRAC virtual media) and a separate, empty evidence drive.
3. If the machine is still running, decide first whether you need its memory. Redacted works on a powered-off machine, so anything held only in RAM is lost at shutdown.

## On the machine

4. **Boot Redacted** from USB, or from the ISO through iDRAC virtual media when remote. It runs from RAM and locks every disk read-only before anything else starts.
5. **Splash and disclaimer.** Press any key.
6. **Start screen.** Enter operator name and case number. Every action is now logged under that name.
7. **Sealing.** Each subject disk is locked and tested.
   - **WRITE GUARD ENGAGED:** continue.
   - **BREACH** (red screen): stop, power off, report.
8. **Probing.** Filesystems are mounted read-only; hardware, disks, OS, VMs and encryption are identified.
9. **Dossier.** Read the SUBJECT summary line, the confidence of each finding and any ENCRYPTION SUSPECTED flags.
10. **Triage** *(v0.3)*: ransom notes, encryption timeline (first and last modified), suspicious files, persistence, collected logs.
11. **Collect evidence** *(v0.3)*: choose the evidence drive. It is the only disk ever unlocked, and every copied file is hashed and logged.
12. **Optional disk image** *(v0.4)*: full image to the evidence drive, verified by hash.
13. **Remote review** *(v0.2)*: at boot, pick the network port that has a cable and type an IP. Connect the investigator laptop by direct cable and use the web UI or the read-only SSH menu, yourself or through an AI agent. See *Remote review* below.

## Closing

14. Open the custody log page and confirm **CHAIN OF CUSTODY VERIFIED**.
15. Generate the case report *(v0.3)*: dossier, findings, timeline, artifact hashes, custody log, as HTML or PDF.
16. Quit (logs the session end), power off, remove the evidence drive.
17. Store the evidence drive securely. Record its hash and who holds it, so custody continues outside Redacted.

**Rule throughout:** do not boot the subject's own operating system until evidence is collected. Do recovery work on copies, never on originals.

---

## Remote review over a direct cable *(v0.2)*

Never connect Redacted to the network the attacker was in. Use a direct Ethernet cable to the investigator laptop, or a switch port on an isolated VLAN.

```
 Investigator laptop                    Subject machine
 Wi-Fi: office/home network             booted from Redacted
 Ethernet: 10.77.77.20/24 ── cable ──   10.77.77.10/24
 (no gateway on this port)              (no gateway, no DNS, firewall on)
```

1. Unplug the subject's network cables, boot Redacted, pick the port with a link and enter an IP (default `10.77.77.10/24`).
2. On the laptop (Ubuntu), give the Ethernet port a static address with no gateway:
   ```
   nmcli con add type ethernet ifname <eth-port> con-name redacted \
     ipv4.method manual ipv4.addresses 10.77.77.20/24 ipv4.never-default yes ipv6.method disabled
   ```
3. Open `https://10.77.77.10` (token shown on the subject's screen) or `ssh investigator@10.77.77.10`. Both open a read-only menu of what is available: dossier, logs, timeline, VM list.
4. An AI agent on the laptop can use the same read-only access. Every command and every view is recorded in the custody log.

Rules: use a different address range on the cable from the laptop's other network; never set a gateway on either end of the cable; Redacted accepts connections only from the one investigator address.

---

## After collection: viewing and analysing the evidence

### What the evidence drive holds

```
<case>/
  custody.jsonl        hash-chained log of everything done
  dossier.json         machine identity and findings
  report.html / .pdf   case report (v0.3)
  artifacts/           collected logs, ransom notes, suspicious files, each hashed (v0.3)
  timeline.csv         modification timeline (v0.3; plaso super-timeline later)
  images/              disk images with hash files (v0.4)
```

### 1. View it on an analysis workstation

Use a clean machine that is **not on the affected network**.

1. Attach the evidence drive and mount it read-only (`mount -o ro`), or attach it through a write blocker.
2. Verify first: re-check the hashes in `custody.jsonl` against the files, and confirm the chain verifies.
3. Open `report.html` for the overview. Open `dossier.json` and `timeline.csv` in any viewer or spreadsheet.
4. Work on copies of artifacts, never on the drive itself.

### 2. Analyse it with standard tools

| Evidence | Tools |
|---|---|
| Windows event logs (.evtx) | Hayabusa or Chainsaw (Sigma rules), EvtxECmd + Timeline Explorer |
| Registry hives, Windows artifacts | RegRipper, Eric Zimmerman's tools |
| ESXi logs (hostd, vmkernel, shell, auth) | grep/less; look for SSH enablement, `esxcli`, `vim-cmd`, mass VM power-off |
| Linux logs | journalctl `--file`, auth.log, wtmp with `last -f` |
| Timeline | plaso/log2timeline into Timesketch |
| Disk images (.E01, .dd) | Autopsy / The Sleuth Kit |
| Suspicious files | hashes against threat intelligence; YARA. Open samples only in an isolated sandbox |

### 3. Analyse it with an AI assistant (such as Claude)

An AI assistant is useful for correlating logs, building a timeline narrative, identifying the ransomware family from notes and extensions, mapping activity to MITRE ATT&CK, and drafting the incident report. Treat its output as leads to verify, not findings.

**What to share:** text artifacts such as `dossier.json`, `timeline.csv`, log excerpts around the encryption window, ransom-note text, file names and hashes. Do not upload disk images, malware binaries or whole user-data folders.

**Before sharing:**

- Check your organisation's AI policy and data-protection duties. Evidence can contain personal data about staff, students or customers.
- Prefer a business plan whose terms exclude training on your data, or a local model on your own hardware for the most sensitive material.
- Remove or mask personal data (names, emails, IP-to-person mappings) where it is not needed.
- Record each share as a custody event: what was shared, with which service, when, and the file hashes.

**Example prompt:**

> Here is a forensic dossier, a modification timeline and ESXi logs from a host that was hit by ransomware. Build a timeline of the attack (initial access, lateral movement, encryption start and end), identify the likely ransomware family with your confidence, list the evidence for each conclusion, and say what else I should collect to confirm it.

*(Planned for v0.3: an "AI briefing pack" export that bundles the text artifacts, masks personal data and records the export in the custody log.)*
