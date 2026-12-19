"""Tkinter desktop UI for the evocode CarPlay owner-anchor workflow."""
from __future__ import annotations

import json
import platform
from pathlib import Path
import sys
import tkinter as tk
import traceback
from tkinter import filedialog, messagebox, simpledialog, ttk

from evocode import __version__, consent
from evocode.hsfz import TGT_HU

from . import hutool_backend
from .backend import Backend
from .controller import Controller
from .debug_log import DebugLog
from .session import Session


class App:
    def __init__(self, window: tk.Tk):
        self.window = window
        self.window.title("evocode — NBT EVO CarPlay owner-CA")
        self.window.geometry("1080x820")
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.controller = Controller()
        self.session = Session(str(Path.home() / "evocode-workspace"))
        self.backend = Backend(self.session, log=lambda text: self.controller.events.put(("log", "", text)))
        self.connected_vin = ""
        self.buttons = []
        self._done_callback = None

        self.workspace = tk.StringVar(value=self.session.workspace)
        self.diag_host = tk.StringVar(value="169.254.199.99")
        self.ssh_host = tk.StringVar(value="169.254.199.99")
        self.target = tk.StringVar(value="0x63")
        self.owner_vin = tk.StringVar()
        self.password = tk.StringVar()
        self.ssh_key = tk.StringVar()
        self.modern = tk.BooleanVar()
        self.identity = tk.StringVar(value="No unit identified")
        self.status = tk.StringVar(value="Read-only actions are safe. Every write requires a separate commit.")
        self.safety = tk.BooleanVar()
        self.anchor_installed = tk.BooleanVar()
        self.preserved = tk.BooleanVar()
        self.phone_verified = tk.BooleanVar()
        self.owner_key = tk.StringVar()
        self.l3_key = tk.StringVar()
        self.stock_nbt = tk.StringVar()
        self.patched_nbt = tk.StringVar()
        self.ncd_backup = tk.StringVar()
        self.starter_cfg = tk.StringVar()
        self.catalog_path = tk.StringVar()
        self.known_hosts = tk.StringVar(value=self.session.known_hosts)
        self.btld = tk.StringVar()
        self.upgrade_index = tk.IntVar(value=1)
        self.fsc_vin = tk.StringVar()
        self.restart = tk.StringVar()
        self.carplay_fsc = tk.StringVar()
        self.usb_mount = tk.StringVar()

        self._build()
        self.debug_log = DebugLog()
        self.window.report_callback_exception = self._callback_error
        self.log("Debug log: %s" % self.debug_log.path)
        self.log("evocode %s; Python %s; %s" % (__version__, sys.version.split()[0], platform.platform()))
        self.window.after(100, self._poll)

    def _build(self):
        outer = ttk.Frame(self.window, padding=10)
        outer.pack(fill="both", expand=True)
        warning = ("EXPERIMENTAL: no successful end-to-end evocode owner-CA apply has been reported on hardware. "
                   "Use only your own NBT EVO, with a charger, verified backups and a rollback plan.")
        ttk.Label(outer, text=warning, foreground="#a00000", wraplength=1020).pack(fill="x", pady=(0, 8))

        connection = ttk.LabelFrame(outer, text="Workspace and independent vehicle identities", padding=8)
        connection.pack(fill="x")
        self._entry(connection, 0, "Workspace", self.workspace, browse=self.choose_workspace)
        self._entry(connection, 1, "Diagnostic host", self.diag_host)
        self._entry(connection, 1, "SSH/dev host", self.ssh_host, col=3)
        self._entry(connection, 2, "Owner VIN (type independently)", self.owner_vin, show="*")
        self._entry(connection, 2, "Diagnostic target", self.target, col=3)
        ttk.Button(connection, text="Open session", command=self.open_session).grid(row=0, column=6, padx=4)
        ttk.Button(connection, text="Save session", command=self.save_session).grid(row=1, column=6, padx=4)
        ttk.Label(connection, textvariable=self.identity).grid(row=3, column=0, columnspan=7, sticky="w", pady=(6, 0))

        self.notebook = ttk.Notebook(outer)
        self.notebook.pack(fill="both", expand=True, pady=8)
        self.window.bind_all("<MouseWheel>", self._scroll_tab)
        self.window.bind_all("<Button-4>", self._scroll_tab)
        self.window.bind_all("<Button-5>", self._scroll_tab)
        self._inspect_tab()
        self._access_tab()
        self._anchor_tab()
        self._install_tab()
        self._apply_tab()
        self._rollback_tab()

        ttk.Label(outer, textvariable=self.status, wraplength=1020).pack(fill="x")
        ttk.Label(outer, text="Activity + on-disk debug log (VINs, credentials, keys and token bytes redacted)") \
            .pack(anchor="w")
        self.log_text = tk.Text(outer, height=10, wrap="word", state="disabled")
        self.log_text.pack(fill="both", expand=False, pady=(4, 0))

    def _tab(self, title: str, text: str):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text=title)
        canvas = tk.Canvas(frame, highlightthickness=0, yscrollincrement=24)
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        content = ttk.Frame(canvas, padding=12)
        item = canvas.create_window((0, 0), window=content, anchor="nw")
        content.bind("<Configure>", lambda _e, c=canvas: c.configure(scrollregion=c.bbox("all")))
        canvas.bind("<Configure>", lambda e, c=canvas, i=item: c.itemconfigure(i, width=e.width))
        frame._evocode_canvas = canvas
        ttk.Label(content, text=text, wraplength=980, justify="left").pack(anchor="w", pady=(0, 10))
        return content

    def _scroll_tab(self, event):
        if isinstance(event.widget, tk.Text):
            return
        tab = self.window.nametowidget(self.notebook.select())
        step = 1 if getattr(event, "num", None) == 5 or getattr(event, "delta", 0) < 0 else -1
        tab._evocode_canvas.yview_scroll(step, "units")
        return "break"

    def _box(self, parent, title):
        box = ttk.LabelFrame(parent, text=title, padding=8)
        box.pack(fill="x", pady=5)
        return box

    def _entry(self, parent, row, label, variable, col=0, show=None, browse=None):
        ttk.Label(parent, text=label).grid(row=row, column=col, sticky="w", padx=3, pady=3)
        entry = ttk.Entry(parent, textvariable=variable, width=30, show=show)
        entry.grid(row=row, column=col + 1, sticky="ew", padx=3)
        parent.columnconfigure(col + 1, weight=1)
        if browse:
            ttk.Button(parent, text="…", width=3, command=browse).grid(row=row, column=col + 2)

    def _action(self, parent, text, command):
        row = getattr(parent, "_evocode_action_row", None)
        if row is None:
            row = ttk.Frame(parent)
            row.grid(row=100, column=0, columnspan=20, sticky="w")
            parent._evocode_action_row = row
        button = ttk.Button(row, text=text, command=command)
        button.pack(side="left", padx=3, pady=3)
        self.buttons.append(button)
        return button

    def _inspect_tab(self):
        tab = self._tab("1 · Inspect / backup",
                        "Establish the baseline before changing anything. A clean CarPlay test starts with 0x0143 "
                        "reporting FSC_NOT_EXISTENT (0xF6). Preserve every other genuine FSC before replacing the anchor.")
        box = self._box(tab, "ENET diagnostics (read-only)")
        self._action(box, "Identify VIN / BTLD / CAFD", self.identify)
        self._action(box, "Read CarPlay baseline", self.read_baseline)
        self._action(box, "Import genuine FSC files", self.import_fscs)
        box = self._box(tab, "Backups")
        self._action(box, "Back up coding NCD", self.backup_coding)
        self._action(box, "Pull original NBTCarHU over SSH", self.pull_nbt)
        box = self._box(tab, "Selected backup artifacts")
        self._entry(box, 0, "Original NBTCarHU", self.stock_nbt,
                    browse=lambda: self._open_file(self.stock_nbt))
        self._entry(box, 1, "Coding backup", self.ncd_backup, browse=lambda: self._open_file(self.ncd_backup))
        ttk.Label(tab, text="Raw tokens and coding contents are never written to the activity log.").pack(anchor="w", pady=8)

    def _access_tab(self):
        tab = self._tab("2 · SSH / keys",
                        "SSH is not needed for ENET FSC reads/writes. It is needed to pull/install NBTCarHU. "
                        "Choose either evocode's unvalidated OPT_DEBUG flash or HU Tool's physical USB path; HU Tool is optional.")
        box = self._box(tab, "SSH authentication (password is memory-only)")
        self._entry(box, 0, "Password", self.password, show="*")
        self._entry(box, 0, "Private key (optional)", self.ssh_key, col=3,
                    browse=lambda: self._open_file(self.ssh_key))
        self._entry(box, 1, "Verified known_hosts", self.known_hosts,
                    browse=lambda: self._open_file(self.known_hosts))
        ttk.Checkbutton(box, text="Modern sshd (skip legacy ssh-rsa)", variable=self.modern) \
            .grid(row=2, column=0, columnspan=3, sticky="w")
        self._action(box, "Probe ports 22 / 23 / 8000", self.check_ssh)
        self._action(box, "Probe OPT_DEBUG state over SSH", self.check_opt_debug)
        box = self._box(tab, "Recovered keys (never printed)")
        self._entry(box, 0, "Owner FSC key", self.owner_key, browse=lambda: self._open_file(self.owner_key))
        self._entry(box, 1, "L3 SecurityAccess key", self.l3_key, browse=lambda: self._open_file(self.l3_key))
        self._action(box, "Generate new owner key", self.generate_key)
        box = self._box(tab, "Evocode OPT_DEBUG enable — high boot risk; not live-unit validated")
        self._entry(box, 0, "Original starter.cfg", self.starter_cfg,
                    browse=lambda: self._open_file(self.starter_cfg))
        self._entry(box, 1, "BTLD id (hex)", self.btld)
        self._action(box, "Dry-run OPT_DEBUG flash", lambda: self.enable_root(False))
        self._action(box, "COMMIT OPT_DEBUG flash", lambda: self.enable_root(True))
        self._action(box, "Dry-run OPT_DEBUG revert", lambda: self.revert_root(False))
        self._action(box, "COMMIT OPT_DEBUG revert", lambda: self.revert_root(True))
        ttk.Label(box, text="Keep the application open until teardown completes. Wrong starter.cfg can prevent the next boot.",
                  foreground="#a00000").grid(row=2, column=0, columnspan=6, sticky="w")
        box = self._box(tab, "Alternative: HU Tool USB SSH enable (persistent SYS_DEBUG; physical reboot; no disable)")
        self.usb_combo = ttk.Combobox(box, textvariable=self.usb_mount, state="readonly", width=65)
        self.usb_combo.grid(row=0, column=0, columnspan=3, sticky="w", padx=3)
        self._action(box, "Refresh FAT mounts", self.refresh_mounts)
        self._action(box, "Build + write SSH-enable USB", self.write_usb)

    def _anchor_tab(self):
        tab = self._tab("3 · Anchor / coding",
                        "Patch only a copy of the complete original NBTCarHU. Genuine FSCs authoritatively select the live "
                        "anchor. With no genuine FSCs, exactly one candidate is required; there is deliberately no force-offset.")
        box = self._box(tab, "Offline trust-anchor patch")
        self._entry(box, 0, "Owner key", self.owner_key, browse=lambda: self._open_file(self.owner_key))
        self._entry(box, 1, "Original NBTCarHU", self.stock_nbt, browse=lambda: self._open_file(self.stock_nbt))
        self._action(box, "Patch owner anchor offline", self.patch_anchor)
        self._action(box, "Re-sign imported FSCs", self.resign_inventory)
        self._entry(box, 2, "Patched NBTCarHU", self.patched_nbt,
                    browse=lambda: self._open_file(self.patched_nbt))
        box = self._box(tab, "Matching-CAFD coding check (read-only; no generic coding editor)")
        self._entry(box, 0, "NCD backup", self.ncd_backup, browse=lambda: self._open_file(self.ncd_backup))
        self._entry(box, 1, "Exact CAFD catalog JSON", self.catalog_path,
                    browse=lambda: self._open_file(self.catalog_path))
        self._action(box, "Inspect CARPLAY_SWT gate", self.inspect_coding)
        ttk.Label(box, text="If disabled, use the existing CLI coding workflow with a recovered coding key; do not change "
                            "coding and anchor/FSC state in one uncontrolled step.").grid(row=2, column=0, columnspan=6, sticky="w")

    def _install_tab(self):
        tab = self._tab("4 · Install / reboot",
                        "The SSH installer keeps the first remote .orig, uploads .new, verifies size, atomically renames, "
                        "restores permissions and remounts read-only. The GUI additionally requires a live diagnostic VIN match.")
        box = self._box(tab, "Install patched NBTCarHU — brick-risk")
        self._entry(box, 0, "Patched NBTCarHU", self.patched_nbt, browse=lambda: self._open_file(self.patched_nbt))
        self._entry(box, 1, "Optional HMI restart command", self.restart)
        self._action(box, "Dry-run install", lambda: self.install_nbt(False))
        self._action(box, "COMMIT install", lambda: self.install_nbt(True))
        ttk.Label(box, text="Leave restart blank for a controlled manual reboot. Do not interrupt the SSH operation.",
                  foreground="#a00000").grid(row=2, column=0, columnspan=6, sticky="w")
        ttk.Checkbutton(tab, text="The patched NBTCarHU is installed and the head unit has rebooted",
                        variable=self.anchor_installed).pack(anchor="w", pady=10)

    def _apply_tab(self):
        tab = self._tab("5 · Mint / apply / verify",
                        "Apply includes re-signed inventory plus the CarPlay token. Store acceptance alone is not success: "
                        "commit succeeds only when every token stores, reads back byte-identically and verifies under your key.")
        box = self._box(tab, "Mint CarPlay 0x0143")
        self._entry(box, 0, "Upgrade index", self.upgrade_index)
        self._entry(box, 0, "Optional 9-char FSC VIN (blank = generic)", self.fsc_vin, col=3)
        self._action(box, "Mint + self-verify CarPlay FSC", self.mint_carplay)
        self._entry(box, 1, "CarPlay FSC", self.carplay_fsc, browse=lambda: self._open_file(self.carplay_fsc))
        ttk.Checkbutton(tab, text="Every wanted old-anchor FSC has been exported, re-signed and included",
                        variable=self.preserved).pack(anchor="w", pady=4)
        ttk.Checkbutton(tab, text="Vehicle is parked, charger connected, original coding/NBTCarHU backups verified",
                        variable=self.safety).pack(anchor="w", pady=4)
        box = self._box(tab, "ENET FSC write — no live end-to-end validation yet")
        self._action(box, "Dry-run apply", lambda: self.apply_fsc(False))
        self._action(box, "COMMIT apply + strict read-back", lambda: self.apply_fsc(True))
        self._action(box, "Read + cryptographically verify CarPlay", self.verify_carplay)
        ttk.Checkbutton(tab, text="Manual: CarPlay menu appeared and a real phone completed a connection",
                        variable=self.phone_verified).pack(anchor="w", pady=8)

    def _rollback_tab(self):
        tab = self._tab("6 · Rollback",
                        "Restoring stock NBTCarHU invalidates owner-signed FSCs. Preserve all original files. The remote .orig "
                        "is restored with the same VIN gate and atomic-file machinery. Re-establish original FSC/coding state "
                        "and repeat read-back plus real feature checks.")
        box = self._box(tab, "Restore remote NBTCarHU.orig")
        self._action(box, "Dry-run firmware revert", lambda: self.revert_nbt(False))
        self._action(box, "COMMIT firmware revert", lambda: self.revert_nbt(True))
        self._action(box, "Read CarPlay after rollback", self.read_after_rollback)
        ttk.Label(tab, text="No automatic success claim is made from a file transfer alone. Check the HMI, original FSCs and coding.",
                  wraplength=960).pack(anchor="w", pady=10)

    def _sync(self):
        self.session.workspace = str(Path(self.workspace.get()).expanduser().resolve())
        for name in ("owner_key", "l3_key", "stock_nbt", "patched_nbt", "ncd_backup", "starter_cfg",
                     "carplay_fsc"):
            setattr(self.session, name, getattr(self, name).get())
        self.session.known_hosts = self.known_hosts.get()
        self.backend.session = self.session

    def _load_vars(self):
        self.workspace.set(self.session.workspace)
        for name in ("owner_key", "l3_key", "stock_nbt", "patched_nbt", "ncd_backup", "starter_cfg",
                     "carplay_fsc"):
            getattr(self, name).set(getattr(self.session, name))
        self.known_hosts.set(self.session.known_hosts)
        self.btld.set(self.session.btld)

    def choose_workspace(self):
        selected = filedialog.askdirectory(title="Choose an existing or empty workspace")
        if selected:
            self.workspace.set(selected)
            self._sync()
            self.save_session()

    def open_session(self):
        selected = filedialog.askopenfilename(title="Open evocode-gui-session.json",
                                              filetypes=[("JSON", "*.json")])
        if not selected:
            return
        try:
            self.session = Session.load(selected)
            self.backend.session = self.session
            self._load_vars()
            problems = self.session.artifact_problems()
            self.log("Opened session; artifact check: %s" % ("; ".join(problems) if problems else "all hashes match"))
        except Exception as e:
            messagebox.showerror("Open session", self._safe(e))

    def save_session(self):
        try:
            self._sync()
            self.backend.save()
            self.log("Session manifest saved (no VIN or credentials)")
        except Exception as e:
            messagebox.showerror("Save session", self._safe(e))

    def _open_file(self, variable):
        selected = filedialog.askopenfilename()
        if selected:
            variable.set(selected)
            self._sync()

    def _output(self, title, name):
        return filedialog.asksaveasfilename(title=title, initialdir=self.workspace.get(), initialfile=name,
                                            confirmoverwrite=False)

    def _target(self):
        return int(self.target.get(), 0)

    def _ssh_args(self):
        return dict(host=self.ssh_host.get(), password=self.password.get(), key_file=self.ssh_key.get(),
                    modern=self.modern.get())

    def _run(self, label, function, done=None):
        try:
            self._sync()
            self._done_callback = done
            self.controller.submit(label, function)
        except Exception as e:
            self._done_callback = None
            messagebox.showerror(label, self._safe(e))

    def _poll(self):
        for kind, label, payload in self.controller.drain():
            if kind == "started":
                self.status.set(label + " — running; do not disconnect or close")
                for button in self.buttons:
                    button.configure(state="disabled")
                self.log("START: " + label)
            elif kind == "log":
                self.log(str(payload))
            elif kind == "error":
                self._done_callback = None
                self.status.set(label + " — failed")
                for button in self.buttons:
                    button.configure(state="normal")
                self.log("ERROR: " + label + ": " + self._safe(payload))
                self.debug_log.write("".join(traceback.format_exception(
                    type(payload), payload, payload.__traceback__)))
                messagebox.showerror(label, self._safe(payload))
            elif kind == "done":
                self.status.set(label + " — finished")
                for button in self.buttons:
                    button.configure(state="normal")
                self._load_vars()
                self.log("DONE: " + label)
                self._show_result(label, payload)
                callback, self._done_callback = self._done_callback, None
                if callback:
                    try:
                        callback(payload)
                    except Exception as e:
                        self.log("Result display failed: " + self._safe(e))
        self.window.after(100, self._poll)

    def _redact(self, text):
        self.debug_log.set_secrets(self.connected_vin, self.owner_vin.get(), self.password.get(),
                                   self.fsc_vin.get())
        return self.debug_log.redact(str(text))

    def _safe(self, error):
        return self._redact(str(error)) or error.__class__.__name__

    def log(self, text):
        self.debug_log.set_secrets(self.connected_vin, self.owner_vin.get(), self.password.get(),
                                   self.fsc_vin.get())
        text = self.debug_log.write(str(text))
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _callback_error(self, error_type, error, tb):
        self.log("ERROR: UI callback: " + self._safe(error))
        self.debug_log.write("".join(traceback.format_exception(error_type, error, tb)))

    def _show_result(self, label, result):
        if isinstance(result, dict):
            visible = {k: v for k, v in result.items() if k != "vin"}
            self.log(json.dumps(visible, indent=2, default=str))
        elif isinstance(result, (list, tuple)):
            self.log("\n".join(str(item) for item in result))
        elif result is not None:
            self.log(str(result))

    def _commit(self, action):
        if not self.safety.get():
            messagebox.showerror(action, "Confirm parked vehicle, charger and verified backups first.")
            return False
        if not self.owner_vin.get().strip():
            messagebox.showerror(action, "Type the owner VIN independently; it is never copied from the connected unit.")
            return False
        phrase = simpledialog.askstring(action, "Type WRITE to authorize this vehicle write:", show="*")
        return phrase == "WRITE"

    def identify(self):
        self._run("Identify unit", lambda: self.backend.identify(self.diag_host.get(), self._target()),
                  done=self._identified)

    def _identified(self, result):
        self.connected_vin = result["vin"]
        self.identity.set("Connected VIN: %s  |  BTLD: %s  |  CAFD: %s"
                          % (result["vin"], result["btld"], ", ".join(result["cafds"]) or "not reported"))
        self.btld.set(self.session.btld)

    def read_baseline(self):
        def action():
            result, warnings = self.backend.read_carplay(self.diag_host.get(), self._target())
            return {"state": result.state, "detail": result.detail, "warnings": warnings,
                    "note": "0xF6/missing is the clean CarPlay baseline" if result.state == "missing" else "inspect before writing"}
        self._run("Read CarPlay baseline", action)

    def read_after_rollback(self):
        def action():
            result, warnings = self.backend.read_carplay(self.diag_host.get(), self._target(), save_inventory=False)
            return {"state": result.state, "detail": result.detail, "warnings": warnings}
        self._run("Read CarPlay after rollback", action)

    def backup_coding(self):
        output = self._output("New coding backup", "carplay-before.ncd")
        if output:
            self._run("Back up coding", lambda: self.backend.backup_coding(self.diag_host.get(), output, self._target()))

    def pull_nbt(self):
        output = self._output("New complete original NBTCarHU backup", "NBTCarHU.original")
        if output:
            args = self._ssh_args()
            self._run("Pull original NBTCarHU", lambda: self.backend.pull_nbt(output=output, **args))

    def check_ssh(self):
        self._run("Probe dev ports", lambda: self.backend.check_ssh(self.ssh_host.get()))

    def check_opt_debug(self):
        args = self._ssh_args()
        self._run("Read OPT_DEBUG state", lambda: self._opt_debug(args))

    def _opt_debug(self, args):
        from evocode import fw, root
        host = args.pop("host")
        try:
            data = fw.pull(host, root.STARTER_PATH, **args)
        except (FileNotFoundError, IOError):
            data = fw.pull(host, root.STARTER_PATH + ".orig", **args)
        state = root.is_enabled(data.decode("latin-1"))
        return {True: "OPT_DEBUG=RUN", False: "OPT_DEBUG=STOP", None: "OPT_DEBUG not found"}.get(state)

    def generate_key(self):
        output = self._output("New private owner key", "owner-key.json")
        if output:
            self._run("Generate owner key", lambda: self.backend.generate_owner_key(output))

    def import_fscs(self):
        paths = filedialog.askopenfilenames(title="Import genuine 188-byte FSCs", filetypes=[("FSC", "*.fsc")])
        if paths:
            self._run("Import genuine FSCs", lambda: self.backend.import_fscs(paths))

    def patch_anchor(self):
        output = self._output("New patched NBTCarHU", "NBTCarHU.owner")
        if output:
            self._run("Patch owner anchor", lambda: self.backend.patch_anchor(output))

    def resign_inventory(self):
        output = filedialog.askdirectory(title="Choose empty directory for re-signed FSCs")
        if output:
            self._run("Re-sign genuine FSC inventory", lambda: self.backend.resign_inventory(output))

    def mint_carplay(self):
        output = self._output("New CarPlay FSC", "carplay-0143.fsc")
        if output:
            self._run("Mint CarPlay FSC", lambda: self.backend.mint_carplay(
                output, self.upgrade_index.get(), self.fsc_vin.get()))

    def inspect_coding(self):
        self._run("Inspect CarPlay coding gate",
                  lambda: self.backend.inspect_coding_gate(self.ncd_backup.get(), self.catalog_path.get()))

    def install_nbt(self, commit):
        if commit and not self._commit("Install patched NBTCarHU"):
            return
        args = self._ssh_args()
        self._run("Install patched NBTCarHU" + (" COMMIT" if commit else " dry-run"),
                  lambda: self.backend.install_nbt(**args, diag_host=self.diag_host.get(),
                                                   owner_vin=self.owner_vin.get(), commit=commit,
                                                   restart=self.restart.get() or None, target=self._target()))

    def apply_fsc(self, commit):
        if commit and not self._commit("Apply owner-signed FSCs"):
            return
        self._run("Apply CarPlay FSC" + (" COMMIT" if commit else " dry-run"),
                  lambda: self.backend.apply_carplay(self.diag_host.get(), self.owner_vin.get(), commit=commit,
                                                     anchor_installed=self.anchor_installed.get(),
                                                     preserve_confirmed=self.preserved.get(), target=self._target()))

    def verify_carplay(self):
        self._run("Verify CarPlay FSC", lambda: self.backend.verify_carplay(self.diag_host.get(), self._target()))

    def enable_root(self, commit):
        if commit and not self._commit("Flash OPT_DEBUG starter.cfg"):
            return
        self._run("OPT_DEBUG flash" + (" COMMIT" if commit else " dry-run"),
                  lambda: self.backend.enable_root(self.diag_host.get(), self.owner_vin.get(), commit=commit,
                                                   btld=self.btld.get(), target=self._target()))

    def revert_root(self, commit):
        if commit and not self._commit("Revert OPT_DEBUG starter.cfg"):
            return
        self._run("OPT_DEBUG revert" + (" COMMIT" if commit else " dry-run"),
                  lambda: self.backend.revert_root(self.diag_host.get(), self.owner_vin.get(), commit=commit,
                                                   btld=self.btld.get(), target=self._target()))

    def revert_nbt(self, commit):
        if commit and not self._commit("Restore original NBTCarHU"):
            return
        args = self._ssh_args()
        self._run("Revert NBTCarHU" + (" COMMIT" if commit else " dry-run"),
                  lambda: self.backend.revert_nbt(**args, diag_host=self.diag_host.get(),
                                                  owner_vin=self.owner_vin.get(), commit=commit,
                                                  restart=self.restart.get() or None, target=self._target()))

    def refresh_mounts(self):
        def done(result):
            self.usb_combo["values"] = [m["target"] for m in result]
            if result:
                self.usb_mount.set(result[0]["target"])
        self._run("List HU Tool FAT mounts", hutool_backend.fat_mounts, done=done)

    def write_usb(self):
        if not self.usb_mount.get():
            messagebox.showerror("HU Tool USB", "Select a mounted FAT/exFAT stick first.")
            return
        if not messagebox.askyesno("HU Tool USB", "Write the verified SSH-enable payload to the selected mounted stick? "
                                                  "You must safely eject it, insert it in the car and reboot."):
            return
        self._run("Write HU Tool SSH-enable USB", lambda: hutool_backend.write_ssh_enable(self.usb_mount.get()))

    def close(self):
        if self.controller.busy:
            messagebox.showwarning("Operation running", "Do not close during a vehicle operation. Wait for teardown and completion.")
            return
        try:
            self._sync()
            self.backend.save()
        except Exception:
            if not messagebox.askyesno("Close", "Session could not be saved. Close anyway?"):
                return
        self.log("GUI closed")
        self.debug_log.close()
        self.window.destroy()


def main():
    window = tk.Tk()
    App(window)
    window.mainloop()
