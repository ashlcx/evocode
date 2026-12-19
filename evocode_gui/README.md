# evocode GUI — NBT EVO CarPlay owner-CA

A step-based Tkinter desktop UI over `evocode`. It reuses evocode's cryptography,
HSFZ/UDS, SWDL and SFTP workflow code; it does not execute shell commands and does
not duplicate the protocol implementation.

> **Experimental / vehicle-brick risk.** Root flashing, NBTCarHU installation and
> FSC apply are not end-to-end validated on live hardware. Use only a car you own
> or have explicit permission to modify, parked with a battery charger. Keep full
> original files and test rollback. A positive `stored` response alone is not success.

## Run

From the evocode repository, with Python 3.9+ and Tkinter installed:

```sh
python -m evocode_gui
# or, after pip install -e .:
evocode-gui
```

On Debian/Ubuntu, Tkinter is typically supplied by `python3-tk`. The core evocode
package remains stdlib-only. SSH actions additionally need evocode's `ssh` extra:

```sh
python -m pip install -e '.[ssh]'
```

## Workflow

1. **Inspect / backup:** identify VIN, BTLD and CAFD over ENET; read CarPlay
   `0x0143`; import genuine 188-byte FSCs; back up coding and the complete original
   `/fs/sda0/opt/car/bin/NBTCarHU`.
2. **SSH / keys:** check dev ports; generate or select the owner key; select the
   recovered L3 key. For initial SSH enablement choose either:
   - evocode's ENET/SWDL `OPT_DEBUG` flash and revert (requires the unit's original,
     version-matched `starter.cfg`; wrong data can prevent the next boot), or
   - HU Tool's physical USB SSH enable (persistent `SYS_DEBUG`, insertion/reboot,
     no corresponding disable operation).
3. **Anchor / coding:** identify the live FSC anchor and patch an offline copy.
   Multiple candidates without validating genuine FSCs are a hard stop. Inspect
   `CARPLAY_SWT` only with an exact CAFD id/version catalog match. Re-sign every
   old-anchor entitlement you want to keep.
4. **Install / reboot:** dry-run or commit the SSH atomic-file installation. Commit
   always confirms the independently entered owner VIN against live diagnostics.
5. **Mint / apply / verify:** mint CarPlay, dry-run the validated token set, then
   explicitly commit. Success requires all stores to succeed and every returned
   token to be byte-identical and valid under the owner key. Separately confirm
   the CarPlay menu and a real phone connection.
6. **Rollback:** restore the remote `NBTCarHU.orig`, reboot and inspect original
   FSC/coding state. Restoring stock invalidates owner-signed FSCs.

There is no force-offset control, arbitrary firmware uploader, generic coding
editor or one-button activation. Coding changes themselves remain in the CLI.

## Sessions and secrets

`evocode-gui-session.json` records artifact paths, sizes and SHA-256 hashes. It
never stores the owner/connected VIN, SSH password, private key material or raw FSC
bytes. Private key files are created mode `0600`; the workspace is requested as
`0700` on POSIX. Selected recorded files are hash-checked again before patching,
installation, apply or rollback.

The activity view is also appended to
`${XDG_STATE_HOME:-~/.local/state}/evocode/evocode-gui.log` (four 1 MiB rotated
backups, mode `0600` on POSIX). Errors include sanitized tracebacks for offline
debugging. Entered VINs/passwords and patterns matching VINs, private keys, secret
JSON fields and long key/token encodings are redacted. Logs still contain useful
diagnostic details such as timestamps, hosts, artifact paths, versions and operation
results; review them before sharing.

Operations run on one non-daemon worker. The window refuses to close while one is
active and there is no mid-flash cancel button. This is an in-process guard, not a
detached privileged worker: a power loss or OS crash can still interrupt a write.

## Optional HU Tool integration

Install the sibling project as a package; no payload code or assets are copied:

```sh
python -m pip install -e ../hutool-linux
```

The GUI calls `hutool.builder.build('evo', 'ssh_enable')`, which verifies the
payload hashes, and `hutool.usb.fat_mounts()/write()` for mounted FAT/exFAT media.
It never formats or writes raw disks. If HU Tool is not installed, evocode's own
OPT_DEBUG route remains available.

## Validation boundary

Offline artifacts and fake-transport behavior are tested. The emulator does not
prove FSC activation. No GUI action has been validated against a physical vehicle.
