"""GTK3 interface for the Enigma unpacker."""

from __future__ import annotations

import os
import threading
import time
from typing import Optional

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Pango", "1.0")

from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

from . import __version__  # noqa: E402
from .backend import (  # noqa: E402
    LaunchedProcess,
    ProcessMemoryBackend,
    find_process_by_exe,
    launch_target,
    list_processes,
)
from .dumper import dump_candidate, dump_modules, wait_for_candidate  # noqa: E402
from .enigma import analyze_candidate, analyze_file  # noqa: E402
from .memory import Candidate, scan_pe_candidates  # noqa: E402
from .pe import machine_name  # noqa: E402
from .static import static_report_text, static_unpack, write_static_report  # noqa: E402

CSS = """
.log-view { font-family: monospace; font-size: 10pt; }
.detail-view { font-family: monospace; font-size: 10pt; }
.status-label { padding: 2px 8px; }
.panel-title { font-weight: bold; }
"""


def _timestamp() -> str:
    return time.strftime("%H:%M:%S")


def _human_size(value: int) -> str:
    if value >= 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MiB"
    if value >= 1024:
        return f"{value / 1024:.1f} KiB"
    return f"{value} B"


class UnpackerWindow(Gtk.ApplicationWindow):
    def __init__(self, application: Gtk.Application, target: Optional[str], pid: Optional[int]):
        super().__init__(application=application, title="Enigma Unpacker")
        self.set_default_size(1180, 720)
        self.set_border_width(6)

        self.memory: Optional[ProcessMemoryBackend] = None
        self.pid: Optional[int] = pid
        self.candidates: list[Candidate] = []
        self.launched: Optional[LaunchedProcess] = None
        self.target_path: Optional[str] = target
        self.busy = False

        self._build_header()
        self._build_layout()
        self._apply_css()

        self.connect("destroy", self._on_destroy)

        if target:
            self.target_entry.set_text(target)
        if pid:
            self.pid_entry.set_text(str(pid))
        self.refresh_processes()
        self.show_all()

    # ------------------------------------------------------------------ UI

    def _build_header(self) -> None:
        header = Gtk.HeaderBar()
        header.set_show_close_button(True)
        header.set_title("Enigma Unpacker")
        header.set_subtitle(f"v{__version__} · PE recovery from live processes")
        self.set_titlebar(header)

        refresh = Gtk.Button(label="Refresh processes")
        refresh.connect("clicked", lambda *_: self.refresh_processes())
        header.pack_start(refresh)

        analyze = Gtk.Button(label="Analyze file")
        analyze.connect("clicked", lambda *_: self.on_analyze())
        header.pack_end(analyze)

    def _build_layout(self) -> None:
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add(outer)

        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        paned.set_position(360)
        outer.pack_start(paned, True, True, 0)

        paned.pack1(self._build_left_panel(), resize=True, shrink=False)
        paned.pack2(self._build_right_panel(), resize=True, shrink=False)

        self.status_label = Gtk.Label(label="ready")
        self.status_label.set_halign(Gtk.Align.START)
        self.status_label.get_style_context().add_class("status-label")
        outer.pack_end(self.status_label, False, False, 0)

    def _build_left_panel(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_margin_end(6)

        target_frame = Gtk.Frame(label="Target executable")
        target_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        target_box.set_border_width(6)
        target_frame.add(target_box)

        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        self.target_entry = Gtk.Entry()
        self.target_entry.set_placeholder_text("/path/to/packed.exe")
        self.target_entry.set_hexpand(True)
        row.pack_start(self.target_entry, True, True, 0)
        browse = Gtk.Button(label="…")
        browse.connect("clicked", lambda *_: self.on_browse())
        row.pack_start(browse, False, False, 0)
        target_box.pack_start(row, False, False, 0)

        launch_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        launch = Gtk.Button(label="Launch && dump")
        launch.connect("clicked", lambda *_: self.on_launch())
        launch_row.pack_start(launch, True, True, 0)
        self.kill_button = Gtk.Button(label="Terminate")
        self.kill_button.set_sensitive(False)
        self.kill_button.connect("clicked", lambda *_: self.on_terminate())
        launch_row.pack_start(self.kill_button, False, False, 0)
        target_box.pack_start(launch_row, False, False, 0)

        out_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        out_row.pack_start(Gtk.Label(label="Output"), False, False, 0)
        self.out_entry = Gtk.Entry()
        self.out_entry.set_text(os.path.abspath("enigma-dumps"))
        self.out_entry.set_hexpand(True)
        out_row.pack_start(self.out_entry, True, True, 0)
        target_box.pack_start(out_row, False, False, 0)

        self.zero_check = Gtk.CheckButton(label="Zero .enigma sections in output")
        target_box.pack_start(self.zero_check, False, False, 0)

        self.static_check = Gtk.CheckButton(label="Rebuild imports for static analysis")
        self.static_check.set_tooltip_text(
            "Rewrite the IAT from the import lookup table and write an import map"
        )
        target_box.pack_start(self.static_check, False, False, 0)

        box.pack_start(target_frame, False, False, 0)

        proc_frame = Gtk.Frame(label="Processes")
        proc_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        proc_box.set_border_width(6)
        proc_frame.add(proc_box)

        attach_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        attach_row.pack_start(Gtk.Label(label="PID"), False, False, 0)
        self.pid_entry = Gtk.Entry()
        self.pid_entry.set_width_chars(8)
        attach_row.pack_start(self.pid_entry, False, False, 0)
        attach = Gtk.Button(label="Attach && scan")
        attach.connect("clicked", lambda *_: self.on_attach())
        attach_row.pack_start(attach, True, True, 0)
        proc_box.pack_start(attach_row, False, False, 0)

        self.process_store = Gtk.ListStore(int, str, str)
        self.process_view = Gtk.TreeView(model=self.process_store)
        self.process_view.set_headers_visible(True)
        for index, title in enumerate(("PID", "Name", "Executable")):
            renderer = Gtk.CellRendererText()
            if index == 2:
                renderer.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(title, renderer, text=index)
            column.set_resizable(True)
            self.process_view.append_column(column)
        self.process_view.connect("row-activated", lambda *_: self.on_attach())

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.add(self.process_view)
        proc_box.pack_start(scroll, True, True, 0)

        box.pack_start(proc_frame, True, True, 0)
        return box

    def _build_right_panel(self) -> Gtk.Widget:
        notebook = Gtk.Notebook()

        candidates_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        candidates_box.set_border_width(6)

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        scan = Gtk.Button(label="Scan process")
        scan.connect("clicked", lambda *_: self.on_scan())
        toolbar.pack_start(scan, False, False, 0)

        dump_best = Gtk.Button(label="Dump best")
        dump_best.connect("clicked", lambda *_: self.on_dump(best=True))
        toolbar.pack_start(dump_best, False, False, 0)

        dump_selected = Gtk.Button(label="Dump selected")
        dump_selected.connect("clicked", lambda *_: self.on_dump(best=False))
        toolbar.pack_start(dump_selected, False, False, 0)

        dump_mods = Gtk.Button(label="Dump modules")
        dump_mods.connect("clicked", lambda *_: self.on_dump_modules())
        toolbar.pack_start(dump_mods, False, False, 0)

        candidates_box.pack_start(toolbar, False, False, 0)

        self.candidate_store = Gtk.ListStore(str, str, int, str, str)
        self.candidate_view = Gtk.TreeView(model=self.candidate_store)
        self.candidate_view.set_headers_visible(True)
        columns = (
            ("Base", 0, 100),
            ("Size", 1, 100),
            ("Score", 2, 60),
            ("Machine", 3, 70),
            ("Path", 4, 400),
        )
        for title, index, width in columns:
            renderer = Gtk.CellRendererText()
            if index == 4:
                renderer.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE)
            column = Gtk.TreeViewColumn(title, renderer, text=index)
            column.set_resizable(True)
            column.set_min_width(width)
            self.candidate_view.append_column(column)
        self.candidate_view.get_selection().connect("changed", lambda *_: self.on_candidate_selected())

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.add(self.candidate_view)
        candidates_box.pack_start(scroll, True, True, 0)

        notebook.append_page(candidates_box, Gtk.Label(label="Candidates"))

        self.detail_view = Gtk.TextView()
        self.detail_view.set_editable(False)
        self.detail_view.set_monospace(True)
        self.detail_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.detail_view.get_style_context().add_class("detail-view")
        detail_scroll = Gtk.ScrolledWindow()
        detail_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        detail_scroll.add(self.detail_view)
        notebook.append_page(detail_scroll, Gtk.Label(label="Details"))

        self.log_view = Gtk.TextView()
        self.log_view.set_editable(False)
        self.log_view.set_monospace(True)
        self.log_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.log_view.get_style_context().add_class("log-view")
        log_scroll = Gtk.ScrolledWindow()
        log_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        log_scroll.add(self.log_view)
        notebook.append_page(log_scroll, Gtk.Label(label="Log"))

        return notebook

    def _apply_css(self) -> None:
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(),
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )

    # -------------------------------------------------------------- helpers

    def log(self, message: str) -> None:
        buffer = self.log_view.get_buffer()
        text = f"[{_timestamp()}] {message}\n"
        buffer.insert(buffer.get_end_iter(), text)
        mark = buffer.create_mark(None, buffer.get_end_iter(), False)
        self.log_view.scroll_mark_onscreen(mark)

    def set_status(self, message: str) -> None:
        self.status_label.set_text(message)

    def set_busy(self, busy: bool, message: str = "") -> None:
        self.busy = busy
        self.set_status(message or ("working…" if busy else "ready"))

    def _ui(self, func, *args) -> None:
        GLib.idle_add(func, *args)

    def _out_dir(self) -> str:
        path = self.out_entry.get_text().strip() or "enigma-dumps"
        return os.path.abspath(os.path.expanduser(path))

    def _selected_pid(self) -> Optional[int]:
        model, tree_iter = self.process_view.get_selection().get_selected()
        if tree_iter is not None:
            return int(model[tree_iter][0])
        text = self.pid_entry.get_text().strip()
        return int(text) if text.isdigit() else None

    def _selected_candidate(self) -> Optional[Candidate]:
        model, tree_iter = self.candidate_view.get_selection().get_selected()
        if tree_iter is None:
            return None
        index = model.get_path(tree_iter).get_indices()[0]
        if 0 <= index < len(self.candidates):
            return self.candidates[index]
        return None

    def _close_memory(self) -> None:
        if self.memory is not None:
            try:
                self.memory.close()
            except Exception:  # noqa: BLE001
                pass
            self.memory = None

    def _open_memory(self, pid: int) -> ProcessMemoryBackend:
        if self.memory is not None and self.pid == pid:
            return self.memory
        self._close_memory()
        self.memory = ProcessMemoryBackend(pid)
        self.pid = pid
        return self.memory

    # ------------------------------------------------------------- actions

    def on_browse(self) -> None:
        dialog = Gtk.FileChooserDialog(
            title="Select target executable",
            parent=self,
            action=Gtk.FileChooserAction.OPEN,
        )
        dialog.add_buttons(
            Gtk.STOCK_CANCEL,
            Gtk.ResponseType.CANCEL,
            Gtk.STOCK_OPEN,
            Gtk.ResponseType.OK,
        )
        pe_filter = Gtk.FileFilter()
        pe_filter.set_name("Windows executables")
        pe_filter.add_pattern("*.exe")
        pe_filter.add_pattern("*.dll")
        dialog.add_filter(pe_filter)
        all_filter = Gtk.FileFilter()
        all_filter.set_name("All files")
        all_filter.add_pattern("*")
        dialog.add_filter(all_filter)

        if dialog.run() == Gtk.ResponseType.OK:
            self.target_entry.set_text(dialog.get_filename())
        dialog.destroy()

    def refresh_processes(self) -> None:
        try:
            processes = list_processes()
        except Exception as exc:  # noqa: BLE001
            self.log(f"process refresh failed: {exc}")
            return
        needle = (self.target_entry.get_text().strip() or "").lower()
        self.process_store.clear()
        for info in processes:
            if info.exe is None:
                continue
            haystack = f"{info.name} {info.exe or ''} {info.cmdline}".lower()
            if needle and needle not in haystack and os.path.basename(needle) not in haystack:
                continue
            self.process_store.append([info.pid, info.name, info.exe or ""])
        self.set_status(f"{len(self.process_store)} process(es) listed")

    def on_analyze(self) -> None:
        path = self.target_entry.get_text().strip()
        if not path or not os.path.isfile(path):
            self.log("select a target executable first")
            return
        if self.busy:
            return
        self.set_busy(True, "analyzing file…")
        self.log(f"analyzing {path}")

        def worker() -> None:
            try:
                report = analyze_file(path)
                self._ui(self._show_analysis, report.to_text())
            except Exception as exc:  # noqa: BLE001
                self._ui(self.log, f"analysis failed: {exc}")
            finally:
                self._ui(self.set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _show_analysis(self, text: str) -> None:
        buffer = self.detail_view.get_buffer()
        buffer.set_text(text)
        self.log("static analysis complete")
        self.set_status("analysis complete")

    def on_attach(self) -> None:
        pid = self._selected_pid()
        if pid is None:
            self.log("select a process or enter a PID")
            return
        self.on_scan(pid)

    def on_scan(self, pid: Optional[int] = None) -> None:
        if self.busy:
            self.log("busy, wait for the current operation")
            return
        pid = pid or self._selected_pid()
        if pid is None:
            self.log("select a process or enter a PID")
            return
        target = self.target_entry.get_text().strip() or None
        self.set_busy(True, f"scanning pid {pid}…")
        self.log(f"scanning pid {pid} for PE images")

        def worker() -> None:
            try:
                memory = self._open_memory(pid)
                candidates = scan_pe_candidates(memory, target_path=target, quick=False)
                self._ui(self._show_candidates, candidates, pid)
            except Exception as exc:  # noqa: BLE001
                self._ui(self.log, f"scan failed: {exc}")
                self._ui(self.set_status, "scan failed")
            finally:
                self._ui(self.set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _show_candidates(self, candidates: list[Candidate], pid: int) -> None:
        self.candidates = candidates
        self.pid_entry.set_text(str(pid))
        self.candidate_store.clear()
        for candidate in candidates:
            self.candidate_store.append(
                [
                    f"0x{candidate.base:08x}",
                    _human_size(candidate.size),
                    candidate.score,
                    machine_name(candidate.header.machine),
                    candidate.path or "[anonymous]",
                ]
            )
        self.log(f"pid {pid}: {len(candidates)} PE candidate(s)")
        for candidate in candidates[:5]:
            self.log(
                f"  0x{candidate.base:08x} score={candidate.score} "
                f"ep=0x{candidate.header.address_of_entry_point:x} "
                f"{candidate.path or '[anonymous]'}"
            )
        self.set_status(f"{len(candidates)} candidate(s)")

    def on_candidate_selected(self) -> None:
        candidate = self._selected_candidate()
        if candidate is None or self.memory is None:
            return
        try:
            text = analyze_candidate(self.memory, candidate)
        except Exception as exc:  # noqa: BLE001
            text = f"failed to read candidate: {exc}"
        buffer = self.detail_view.get_buffer()
        buffer.set_text(text)

    def on_launch(self) -> None:
        if self.busy:
            self.log("busy, wait for the current operation")
            return
        path = self.target_entry.get_text().strip()
        if not path or not os.path.isfile(path):
            self.log("select a target executable first")
            return
        out_dir = os.path.join(self._out_dir(), time.strftime("launch-%Y%m%d-%H%M%S"))
        zero = self.zero_check.get_active()
        static = self.static_check.get_active()
        self.set_busy(True, "launching target…")
        self.log(f"launching {path}")

        def worker() -> None:
            launched = None
            try:
                log_path = os.path.join(out_dir, "target.log")
                os.makedirs(out_dir, exist_ok=True)
                launched = launch_target(
                    path,
                    [],
                    wine=True,
                    cwd=os.path.dirname(path),
                    log_path=log_path,
                )
                self.launched = launched
                self._ui(self.kill_button.set_sensitive, True)
                self._ui(self.log, f"wrapper pid {launched.popen.pid}; waiting for target process")

                info = find_process_by_exe(path, timeout=60, launched_pid=launched.popen.pid)
                if info is None:
                    self._ui(self.log, "target process not found")
                    self._ui(self.log, launched.log_tail())
                    return
                launched.target_pid = info.pid
                self._ui(self.log, f"target pid {info.pid} ({info.name})")
                memory = self._open_memory(info.pid)
                candidate = wait_for_candidate(
                    memory,
                    target_path=path,
                    timeout=25.0,
                )
                if candidate is None:
                    self._ui(self.log, "no PE candidate appeared")
                    return
                candidates = scan_pe_candidates(memory, target_path=path, quick=True)
                self._ui(self._show_candidates, candidates, info.pid)
                result = dump_candidate(
                    memory,
                    candidate,
                    out_dir,
                    zero_enigma=zero,
                    write_raw=True,
                )
                self._ui(self.log, f"dumped 0x{candidate.base:08x} -> {result.output_path}")
                self._ui(self.log, f"valid PE: {result.valid}")
                if static and result.valid:
                    self._static_rebuild(result)
                self._ui(self.set_status, f"dumped to {out_dir}")
            except Exception as exc:  # noqa: BLE001
                self._ui(self.log, f"launch/dump failed: {exc}")
                if launched is not None:
                    self._ui(self.log, launched.log_tail())
            finally:
                self._ui(self.set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def on_terminate(self) -> None:
        if self.launched is not None:
            self.launched.terminate()
            self.log("target terminated")
            self.launched = None
            self.kill_button.set_sensitive(False)

    def _static_rebuild(self, result) -> None:
        report = static_unpack(result.output_path)
        report_path = write_static_report(report)
        self._ui(self.log, static_report_text(report))
        self._ui(self.log, f"static report: {report_path}")

    def on_dump(self, best: bool) -> None:
        if self.busy:
            self.log("busy, wait for the current operation")
            return
        if not self.candidates or self.memory is None:
            self.log("scan a process first")
            return
        candidate = self.candidates[0] if best else self._selected_candidate()
        if candidate is None:
            self.log("select a candidate first")
            return
        out_dir = self._out_dir()
        zero = self.zero_check.get_active()
        static = self.static_check.get_active()
        self.set_busy(True, "dumping…")
        self.log(f"dumping 0x{candidate.base:08x} to {out_dir}")

        def worker() -> None:
            try:
                result = dump_candidate(
                    self.memory,
                    candidate,
                    out_dir,
                    zero_enigma=zero,
                    write_raw=True,
                )
                self._ui(self.log, f"image: {result.output_path}")
                self._ui(self.log, f"raw:   {result.raw_path}")
                self._ui(self.log, f"valid: {result.valid}" + (f" ({result.validation_error})" if result.validation_error else ""))
                if static and result.valid:
                    self._static_rebuild(result)
                self._ui(self.set_status, f"dumped to {out_dir}")
            except Exception as exc:  # noqa: BLE001
                self._ui(self.log, f"dump failed: {exc}")
            finally:
                self._ui(self.set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def on_dump_modules(self) -> None:
        if self.busy or self.memory is None:
            self.log("scan a process first")
            return
        out_dir = os.path.join(self._out_dir(), "modules")
        self.set_busy(True, "dumping modules…")

        def worker() -> None:
            try:
                report = dump_modules(self.memory, out_dir)
                self._ui(self.log, f"wrote {len(report)} module mapping(s) to {out_dir}")
                self._ui(self.set_status, f"{len(report)} module(s) dumped")
            except Exception as exc:  # noqa: BLE001
                self._ui(self.log, f"module dump failed: {exc}")
            finally:
                self._ui(self.set_busy, False)

        threading.Thread(target=worker, daemon=True).start()

    def _on_destroy(self, *_args) -> None:
        self._close_memory()


class UnpackerApplication(Gtk.Application):
    def __init__(self, target: Optional[str], pid: Optional[int]):
        super().__init__(application_id="io.github.ajtabjs.EnigmaUnpack", flags=0)
        self.target = target
        self.pid = pid
        self.window: Optional[UnpackerWindow] = None

    def do_activate(self) -> None:
        if self.window is None:
            self.window = UnpackerWindow(self, self.target, self.pid)
        self.window.present()


def run_gui(target: Optional[str] = None, pid: Optional[int] = None) -> int:
    application = UnpackerApplication(target, pid)
    return application.run([])


if __name__ == "__main__":
    raise SystemExit(run_gui())
