# Field guide: collecting evidence from a server with Redacted

For a VMware ESXi host (or any server) after a ransomware attack. Allow time:
collection takes minutes, a full disk image about 1 hour per 300–500 GiB over USB 3.

## Before you go

1. **Write the Redacted ISO to a USB stick** (Burn It!, `dd`, or any USB writer), or keep the ISO ready for iDRAC virtual media.
   Check the download first: `sha256sum -c SHA256SUMS`.
2. **Prepare the evidence drive** on your own computer: a USB disk or SSD larger than the disks you will image.
   ```
   sudo wipefs -a /dev/sdX                      # the NEW evidence drive: double-check with lsblk
   echo 'type=7' | sudo sfdisk /dev/sdX
   sudo mkfs.exfat -L REDACTED-EV /dev/sdX1
   ```
   Redacted only ever writes to a drive labelled exactly `REDACTED-EV`, and never formats anything.
3. Note the server's disk or RAID volume sizes (iDRAC: Storage → Virtual Disks).

## At the server

1. **Photograph the screen and the server** (front, labels, cables) before touching anything. Note the time.
2. **Decide on memory.** If the server is still running and memory matters, capture it first with another tool; Redacted works on a powered-off machine.
3. **Shut the server down** (or power it off if the attack may still be running), and **unplug its network cables**.
4. **Attach Redacted**: plug in the USB stick, or in iDRAC: Virtual Console → Virtual Media → Map CD/DVD → the ISO.
5. **Do not plug in the evidence drive yet.** On some machines two USB sticks at power-on stop the boot ("Unable to find a medium containing a live file system"). Plug it in once the Redacted case file is on screen (step 11 lists it; choose Rescan if it is not there).
6. **Boot from it**: F11 (Dell boot menu) → the USB stick or Virtual CD. Choose the first entry, *Live system*.
7. Wait for the Quiet Byte splash, read the disclaimer, press any key.
8. **Enter your name and the case number**, choose *I am authorised, begin*.
9. **Watch the briefing**: every disk must show `LOCKED` (or `NO MEDIUM` for empty drives) and the header must say `WRITE GUARD: ENGAGED`.
   A red **BREACH** screen means stop: power off and report.
10. Press **Enter** for the case file. Read the summary: OS, datastores, virtual machines, **ENCRYPTION SUSPECTED**.
11. Press **e** for **Evidence**:
    1. Choose your `REDACTED-EV` drive and confirm. Only that drive is unlocked.
    2. **Collect logs, configs, ransom notes and timeline** (minutes).
    3. **Image** each disk or RAID volume you need (hours). The disk stays locked; the image is verified when it finishes (`IMAGE VERIFIED`).
12. Press **l** for the **custody log**: it must say `CHAIN OF CUSTODY VERIFIED`.
13. Press **q** to quit (the evidence drive is synced and unmounted), then power off and unplug the evidence drive.
14. Label the evidence drive (case number, date, your name), record who holds it, store it securely.

## On the evidence drive

```
<case>/
  custody.jsonl    hash-chained log of everything done, under your name
  dossier.json     what the machine is, with confidence for each finding
  manifest.csv     every collected file with its SHA-256
  timeline.csv     files modified per hour, per filesystem (spikes = mass encryption)
  artifacts/       collected files, by source device, original folder layout
  images/          E01 disk images (+ .acquire.log, .verify.log)
```

Open E01 images with Autopsy, FTK Imager, X-Ways or `ewfmount`. Verify again any time with `ewfverify`.

## Known limits (v0.1.1)

- **ESXi 7 and 8** keep their logs on an OSDATA (VMFS-L) partition that Redacted cannot read directly. Image that disk: the logs are inside the image for lab analysis.
- VMFS datastores are read with vmfs-tools; if a datastore will not mount, image the disk.
- Encrypted volumes (LUKS, BitLocker) are reported, not opened.
- No network access yet (v0.2): everything happens on the server's own screen or iDRAC console.
- First real-hardware use: if anything looks wrong, stop and take a second copy with another tool.
