#!/usr/bin/python3 -IB
"""KIN Desktop. The existing local agent owns every session and policy decision."""

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango

HERE = Path(__file__).resolve().parent
THEME = Path.home() / ".local/state/omarchy/current/theme/colors.toml"
VERT = Gtk.Orientation.VERTICAL
VALID = re.compile("[a-zA-Z0-9_-]{1,40}")


def palette():
    try:
        raw = tomllib.loads(THEME.read_text())
    except (ValueError, OSError):
        raw = {}

    def color(name, default):
        value = raw.get(name)
        return (
            value
            if isinstance(value, str) and re.fullmatch("#[0-9A-Fa-f]{6}", value)
            else default
        )

    bg = color("background", "#0c1019")
    fg = color("foreground", "#eeeff5")
    accent = color("accent", "#3859db")

    def luminance(c):
        return sum(int(c[i : i + 2], 16) * w for i, w in [(1, 0.299), (3, 0.587), (5, 0.114)])

    light = luminance(bg) > 140
    return f"""
    @define-color base {bg};
    @define-color ink {fg};
    @define-color tint {accent};
    @define-color detail {color("accent", "#2945a3") if light else color("bright_blue", "#91adff")};
    @define-color contrast {"#10121c" if luminance(accent) > 155 else "#ffffff"};
    @define-color good {color("green", "#32744e") if light else color("bright_green", "#91c8ac")};
    @define-color warning {"#9b480d" if light else "#ffbd7d"};
    """


CSS = """
window.kin {background:@base; color:@ink; font-family:"Adwaita Sans",sans-serif; font-size:15px;}
.surface {background:@base;}
.rail {background:mix(@base,@ink,0.048);border-right:1px solid alpha(@ink,0.10); padding:22px 14px 15px;}
.brand {font-size:19px; font-weight:800; letter-spacing:4px;}
.quiet {color:alpha(@ink,0.65);font-size:13px;}
.eyebrow {color:alpha(@ink,0.60);font-size:11px; font-weight:700;letter-spacing:1.3px;}
.title {font-size:17px;font-weight:650;}
.hero {font-size:31px;font-weight:650;letter-spacing:-0.9px;}
.bar {border-bottom:1px solid alpha(@ink,0.11);padding:15px 24px;}
.kin button {transition:none;background:none;box-shadow:none;text-shadow:none;border:1px solid transparent;color:@ink;min-height:22px;padding:8px 12px;border-radius:9px;font-weight:500;}
.kin button:hover {background:alpha(@ink,0.085);}
.kin button:focus-visible {outline:2px solid @detail;}
.kin button:disabled {opacity:0.47;}
.kin button.outline {border:1px solid alpha(@ink,0.18);}
.kin button.chosen {background:mix(@base,@tint,0.23);color:@ink;}
.kin button.primary {background:@tint;color:@contrast;font-weight:700;}
.kin button.primary:hover {background:mix(@tint,@contrast,0.10);}
.kin button.action {border:1px solid alpha(@ink,0.13);background:alpha(@ink,0.038);padding:13px 16px;}
.kin button.action:hover {background:alpha(@detail,0.12);border-color:alpha(@detail,0.5);}
.kin entry {background:alpha(@ink,0.05); color:@ink; border:1px solid alpha(@ink,0.18); box-shadow:none; padding:8px; border-radius:8px;min-height:20px;}
.kin entry:focus-within {border-color:@detail; outline:none;}
.compose {border:1px solid alpha(@ink,0.21);background:mix(@base,@ink,0.06);border-radius:15px;padding:10px;}
.compose:focus-within {border-color:alpha(@detail,0.72);}
.kin .compose entry {background:transparent; border:none; font-size:16px;}
.kin .compose button {padding:8px 13px;}
.kin .accent {color:@detail;}
.kin .ok {color:@good;}
.kin .warn {color:@warning;}
.message {font-size:16px;}
.bubble {padding:13px 17px;border-radius:16px 16px 4px 16px;background:mix(@base,@tint,0.24);}
.result {padding:16px 18px;border-left:3px solid @detail;background:alpha(@ink,0.047);}
.kin separator {background:alpha(@ink,0.12);}
.kin selection {background:@tint;color:@contrast;}
"""


def label(text, style="", wrap=False):
    w = Gtk.Label(label=text, xalign=0, wrap=wrap)
    if wrap:
        w.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        w.set_width_chars(1)
    else:
        w.set_ellipsize(Pango.EllipsizeMode.END)
    if style:
        w.add_css_class(style)
    return w


def stack(*children, gap=10, vertical=True):
    w = Gtk.Box(orientation=VERT if vertical else Gtk.Orientation.HORIZONTAL, spacing=gap)
    for c in children:
        w.append(c)
    return w


def row(*children, gap=10):
    return stack(*children, vertical=False, gap=gap)


def expand(w):
    w.set_hexpand(True)
    return w


def padding(w, x=0, y=0):
    w.set_margin_start(x)
    w.set_margin_end(x)
    w.set_margin_top(y)
    w.set_margin_bottom(y)
    return w


def clear(w):
    while child := w.get_first_child():
        w.remove(child)


def button(text, fn, style="", icon=None):
    w = Gtk.Button()
    if icon:
        image = Gtk.Image.new_from_icon_name(icon)
        w.set_child(row(image, expand(label(text))) if text else image)
    else:
        w.set_label(text)
    if style:
        w.add_css_class(style)
    w.connect("clicked", lambda *_: fn())
    return w


def scroll(child):
    view = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
    view.set_child(child)
    return view


def clean(text):
    return "".join(c for c in text if c in "\n\t" or c.isprintable())


class Bridge:
    def __init__(self, options, callback):
        self.callback = callback
        self.process = subprocess.Popen(
            ["/usr/bin/python3", "-ESB", str(HERE / "console.py"), *options],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=HERE,
        )
        threading.Thread(target=self.listen, daemon=True).start()

    def listen(self):
        try:
            for line in self.process.stdout:
                GLib.idle_add(self.callback, json.loads(line))
        finally:
            GLib.idle_add(self.callback, {"offline": True})

    def send(self, data):
        self.process.stdin.write((json.dumps(data) + "\n").encode())
        self.process.stdin.flush()

    def close(self):
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=3)
        self.process.stdout.close()


class Desktop(Gtk.ApplicationWindow):
    def __init__(self, app, options, bridge=Bridge):
        super().__init__(
            application=app, title="KIN Desktop", default_width=1100, default_height=740
        )
        self.set_size_request(790, 560)
        self.add_css_class("kin")
        self.options = options
        self.model = ""
        self.current = "main"
        self.pending = None
        self.review = None
        self.dead = False
        self.exit_confirmed = False
        self.exiting = False
        self.threads = {}
        self.styles = Gtk.CssProvider()
        Gtk.StyleContext.add_provider_for_display(
            self.get_display(), self.styles, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        self.styles.load_from_string(palette() + CSS)
        self.watch = None
        if THEME.parent.is_dir():
            self.watch = Gio.File.new_for_path(str(THEME.parent.parent)).monitor_directory(
                Gio.FileMonitorFlags.NONE, None
            )
            self.watch.connect(
                "changed", lambda *_: self.styles.load_from_string(palette() + CSS)
            )
        self.build()
        self.switch("main")
        self.backend = bridge(options, self.receive)
        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self.key)
        self.add_controller(keys)
        self.connect("close-request", self.shutdown)

    def build(self):
        icon = Gtk.Image.new_from_file(str(HERE / "kin.svg"))
        icon.set_pixel_size(35)
        brand = padding(row(icon, expand(label("KIN", "brand"))), 9, 3)
        self.new = button("New thread", self.new_thread, "outline", "list-add-symbolic")
        self.threads_box = stack(gap=3)
        self.guard = button(
            "Guard", lambda: self.command("/alerts", "main"), icon="security-high-symbolic"
        )
        self.health = label("Checking monitor", "quiet")
        self.rail = stack(
            brand,
            padding(self.new, 0, 12),
            self.guard,
            button(
                "Scheduled jobs", lambda: self.command("/jobs", "main"), icon="alarm-symbolic"
            ),
            button(
                "Skills & plans", lambda: self.command("/skills"), icon="view-grid-symbolic"
            ),
            button("Memory", lambda: self.command("/notes"), icon="user-bookmarks-symbolic"),
            button(
                "Activity", lambda: self.command("/audit"), icon="document-open-recent-symbolic"
            ),
            padding(Gtk.Separator(), 6, 9),
            padding(label("THREADS", "eyebrow"), 12, 3),
            scroll(self.threads_box),
            Gtk.Separator(),
            padding(self.health, 10, 6),
            gap=4,
        )
        if any(x == "--workspace" or x.startswith("--workspace=") for x in self.options):
            self.rail.insert_child_after(
                button(
                    "Workspace", lambda: self.command("/files", "main"), icon="folder-symbolic"
                ),
                self.guard,
            )
        self.rail.set_size_request(234, -1)
        self.rail.set_hexpand(False)
        self.rail.add_css_class("rail")
        self.title_text = label("main", "title")
        self.info = label("Starting local model…", "quiet")
        self.info.set_max_width_chars(34)
        self.access = button("Session", lambda: self.command("/status"), "outline")
        header = row(expand(self.title_text), self.info, self.access, gap=16)
        header.add_css_class("bar")
        self.feed = stack(gap=18)
        self.scroll = scroll(padding(self.feed, 36, 26))
        self.prompt = Gtk.Entry(
            placeholder_text="Message Kin or type a command…", max_length=2048
        )
        self.prompt.connect("activate", lambda *_: self.submit())
        self.send = button("", self.submit, "primary", "go-up-symbolic")
        self.send.set_tooltip_text("Send message  ·  Enter")
        compose = row(expand(self.prompt), self.send)
        compose.add_css_class("compose")
        self.state = label("", "quiet")
        help_button = button("Shortcuts", self.help)
        mode = "Local history" if "--persist" in self.options else "Temporary history"
        if "--semantic" in self.options:
            mode += "   ·   Semantic recall"
        mode += "   ·   " + ("Read only" if "--read-only" in self.options else "Review writes")
        controls = row(expand(label(mode, "quiet")), help_button)
        footer = padding(stack(self.state, compose, controls, gap=6), 34, 9)
        content = stack(header, self.scroll, footer, gap=0)
        root = row(self.rail, expand(content), gap=0)
        root.add_css_class("surface")
        self.set_child(root)

    def key(self, _, key, code, modifiers):
        ctrl = bool(modifiers & Gdk.ModifierType.CONTROL_MASK)
        if key == Gdk.KEY_F1 or ctrl and key == Gdk.KEY_question:
            self.help()
        elif ctrl and key in (Gdk.KEY_q, Gdk.KEY_w):
            self.close()
        elif ctrl and key == Gdk.KEY_n:
            self.new_thread()
        elif ctrl and key == Gdk.KEY_l:
            self.prompt.grab_focus()
        elif ctrl and key == Gdk.KEY_g:
            self.command("/alerts", "main")
        else:
            return False
        return True

    def dialog(self, title, body):
        dialog = Gtk.Window(
            title=title,
            transient_for=self,
            modal=True,
            destroy_with_parent=True,
            default_width=430,
        )
        dialog.add_css_class("kin")
        body.add_css_class("surface")
        dialog.set_child(padding(body, 22, 22))
        keys = Gtk.EventControllerKey()
        keys.connect(
            "key-pressed",
            lambda _, k, *args: (dialog.close() or True) if k == Gdk.KEY_Escape else False,
        )
        dialog.add_controller(keys)
        dialog.present()
        return dialog

    def help(self):
        body = stack(
            label("Keyboard shortcuts", "title"),
            label(
                "Ctrl N     New thread\nCtrl L     Focus message\nCtrl G     Open Guard\nEnter      Send\nEsc          Dismiss dialog\nCtrl Q     Quit",
                wrap=True,
            ),
            label("Commands", "title"),
            label(
                "/recall question    Summarize earlier work\n/search words    Find earlier messages\n/plan auto demo goal    Preview a plan\n/step    Run one step\n/resume    Continue a plan\n/revoke    End this session",
                wrap=True,
            ),
        )
        win = self.dialog("Shortcuts", body)
        body.append(button("Close", win.close, "outline"))

    def new_thread(self):
        entry = Gtk.Entry(placeholder_text="Thread name", max_length=40)
        hint = label("Use letters, numbers, hyphens or underscores.", "quiet", True)
        body = stack(label("New thread", "title"), entry, hint)
        win = self.dialog("New thread", body)

        def create():
            name = entry.get_text().strip()
            if not VALID.fullmatch(name) or name in self.threads:
                hint.set_text("Choose a unique name using the allowed characters.")
                return
            win.close()
            self.switch(name)

        body.append(
            row(
                expand(button("Cancel", win.close, "outline")),
                expand(button("Create", create, "primary")),
            )
        )
        entry.connect("activate", lambda *_: create())
        entry.grab_focus()

    def refresh_rail(self):
        clear(self.threads_box)
        for name, item in self.threads.items():
            w = button(
                ("●  " if item["unread"] else "") + name,
                lambda n=name: self.switch(n),
                "chosen" if name == self.current else "",
                "format-justify-left-symbolic",
            )
            w.set_tooltip_text(name)
            self.threads_box.append(w)

    def thread(self, name):
        return self.threads.setdefault(
            name,
            {
                "history": [],
                "status": "",
                "draft": "",
                "loaded": False,
                "unread": False,
                "active": True,
                "command": "",
            },
        )

    def switch(self, name):
        if self.current in self.threads:
            self.thread(self.current)["draft"] = self.prompt.get_text()
        self.current = name
        item = self.thread(name)
        item["unread"] = False
        self.prompt.set_text(item["draft"])
        self.title_text.set_text(name)
        self.refresh_rail()
        self.render()
        self.load_current()
        self.prompt.grab_focus()

    def load_current(self):
        if (
            self.model
            and not self.pending
            and not self.thread(self.current)["loaded"]
            and not self.dead
        ):
            self.command("")

    def write(self, data):
        try:
            self.backend.send(data)
        except (BrokenPipeError, OSError, ValueError):
            self.receive({"offline": True})

    def submit(self):
        text = self.prompt.get_text().strip()
        if not text or not self.ready():
            return
        if text == "/quit":
            self.prompt.set_text("")
            self.close()
            return
        self.prompt.set_text("")
        if text == "/clear " + self.current:
            name = self.current
            body = stack(
                label("Clear " + name + "?", "title", True),
                label(
                    "This permanently removes this thread’s history, skills, plan, notes and activity.",
                    wrap=True,
                ),
            )
            dialog = self.dialog("Clear thread", body)

            def erase():
                dialog.close()
                self.command(text, name)

            body.append(
                row(
                    expand(button("Keep thread", dialog.close, "outline")),
                    expand(button("Clear thread", erase, "primary")),
                )
            )
            return
        self.command(text)

    def ready(self):
        return bool(self.model and not self.pending and not self.review and not self.dead)

    def command(self, text, name=None):
        if not self.ready():
            self.state.set_text("Wait for the current operation to finish.")
            return
        if name and self.current != name:
            if not self.thread(name)["loaded"]:
                self.thread(name)["loaded"] = True
            self.switch(name)
        item = self.thread(self.current)
        self.pending = self.current
        item.update(
            command=text,
            suggestion=None,
            status=text if text and not text.startswith("/") else "",
        )
        self.render()
        self.write({"thread": self.current, "prompt": text})

    def receive(self, event):
        if self.exiting:
            return
        if event.get("offline"):
            self.dead = True
            self.pending = None
            self.info.set_text("Agent offline")
            self.render()
            return
        if "guard" in event:
            data = event["guard"]
            live = data["monitor"] == "recent heartbeat"
            warn = data["open"] or not live
            self.health.set_css_classes(["quiet", "warn" if warn else "ok"])
            self.health.set_text(
                f"●  {data['urgent']} urgent  ·  {data['open']} open"
                if live and data.get("urgent")
                else f"●  {data['watched']} watched  ·  {data['open']} open"
                if live
                else "●  Guard  ·  " + data["monitor"]
            )
            return
        if "ready" in event:
            self.model = event["ready"]
            self.info.set_text(self.model)
        for name in event.get("names", []):
            if VALID.fullmatch(name):
                self.thread(name)
        if "review" in event:
            self.approval(event)
            return
        name = event.get("thread")
        if name:
            item = self.thread(name)
            if "progress" in event:
                item["status"] = event["progress"]
            else:
                self.pending = None
                history = event.get("history", item["history"])
                reply = event.get("reply", "")
                if history and history[-1][1] == reply and not item["command"].startswith("/"):
                    reply = ""
                item.update(
                    history=history,
                    status=reply,
                    suggestion=event.get("suggestion"),
                    loaded=True,
                    unread=name != self.current,
                    active=event.get("active", item["active"]),
                )
        self.refresh_rail()
        self.render()
        self.load_current()

    def approval(self, event):
        if self.review or self.pending != event["thread"]:
            self.write({"deny": True})
            return
        entry = Gtk.Entry(placeholder_text="Type SAVE to approve once", max_length=64)
        note = label(json.dumps(event["review"], ensure_ascii=True), "message", True)
        attrs = Pango.AttrList()
        attrs.insert(Pango.attr_insert_hyphens_new(False))
        note.set_attributes(attrs)
        note.set_selectable(True)
        note.set_focusable(False)
        mode = "Persistent note" if event["persistent"] else "Temporary note"
        countdown = label("", "quiet")
        body = stack(
            label("Review memory request", "title"),
            label(mode + "  ·  " + event["thread"], "accent", True),
            padding(note, 0, 10),
            entry,
            countdown,
        )
        win = self.dialog("KIN approval", body)
        self.review = win
        expires = time.monotonic() + 60

        def respond(allow):
            if self.review is not win:
                return
            self.review = None
            accepted = allow and entry.get_text() == "SAVE" and time.monotonic() < expires
            self.write({"approve": event["nonce"]} if accepted else {"deny": True})
            win.destroy()

        def tick():
            if self.review is not win:
                return False
            left = expires - time.monotonic()
            countdown.set_text(f"{max(0, int(left))} seconds remaining")
            if left <= 0:
                respond(False)
                return False
            return True

        deny = button("Deny", lambda: respond(False), "outline")
        allow = button("Save once", lambda: respond(True), "primary")
        allow.set_sensitive(False)
        entry.connect("changed", lambda *_: allow.set_sensitive(entry.get_text() == "SAVE"))
        body.append(row(expand(deny), expand(allow)))
        win.connect("close-request", lambda *_: respond(False) or True)
        tick()
        GLib.timeout_add(500, tick)
        entry.grab_focus()

    def welcome(self):
        mark = Gtk.Image.new_from_file(str(HERE / "kin.svg"))
        mark.set_pixel_size(58)
        mark.set_halign(Gtk.Align.START)
        hero = stack(
            mark,
            label("What should we work on?", "hero", True),
            label("Choose a starting point or ask Kin below.", "quiet", True),
            gap=12,
        )
        hero.set_valign(Gtk.Align.CENTER)
        hero.set_vexpand(True)
        hero.set_margin_start(12)
        hero.set_margin_end(12)
        hero.append(padding(Gtk.Separator(), 0, 4))
        for title, detail, cmd, icon in [
            (
                "Review Guard",
                "Check monitored files and open alerts",
                "/alerts",
                "security-high-symbolic",
            ),
            (
                "Explore skills",
                "Build a research plan or compare reports",
                "/skills",
                "view-grid-symbolic",
            ),
            (
                "Try a local report",
                "Summarize the sample validation score",
                "/run brief demo",
                "document-open-symbolic",
            ),
        ]:
            b = button(
                "", lambda c=cmd: self.command(c, "main" if c == "/alerts" else None), "action"
            )
            symbol = Gtk.Image.new_from_icon_name(icon)
            symbol.add_css_class("accent")
            symbol.set_pixel_size(21)
            b.set_child(
                row(
                    symbol,
                    expand(stack(label(title), label(detail, "quiet", True), gap=2)),
                    label("↗", "accent"),
                    gap=15,
                )
            )
            b.set_sensitive(self.ready())
            hero.append(b)
        self.feed.append(hero)

    def render(self):
        clear(self.feed)
        item = self.thread(self.current)
        self.send.set_sensitive(self.ready())
        self.access.set_sensitive(self.ready())
        self.new.set_sensitive(bool(self.model))
        if self.dead:
            self.state.set_text(
                "Agent stopped. Check the local model and sandbox, then reopen KIN."
            )
        elif self.pending:
            self.state.set_text("Working in " + self.pending + "…")
        elif not item["active"]:
            self.state.set_text("Session inactive. Use /renew to start a fresh session.")
        else:
            self.state.set_text("")
        self.state.set_visible(bool(self.state.get_text()))
        if not item["history"] and not item["status"]:
            self.welcome()
        for question, answer in item["history"]:
            q = label(clean(question), "bubble", True)
            q.set_selectable(True)
            q.set_margin_start(85)
            a = label(clean(answer), "message", True)
            a.set_selectable(True)
            self.feed.append(q)
            self.feed.append(stack(label("KIN", "accent"), a))
        cmd = item["command"]
        if item["status"]:
            text = clean(item["status"])
            if cmd == "/status" and text.startswith("{"):
                data = json.loads(text)
                text = "\n".join(
                    [
                        f"Device    {data['identity']['device']}",
                        f"Session    {data['identity']['session']}",
                        "Reports    " + ", ".join(data["reports"]),
                        "Workspace    "
                        + ", ".join(k for k in ("workspace", "drafts", "tests") if data.get(k)),
                        "Note review    " + ("on" if data["note_review"] else "off"),
                    ]
                )
            msg = label(text, "message", True)
            msg.set_selectable(True)
            panel = stack(
                label(
                    cmd.split(" ")[0].lstrip("/").upper()
                    if cmd.startswith("/")
                    else ("YOU" if self.pending else "KIN"),
                    "eyebrow",
                ),
                msg,
            )
            panel.add_css_class("result")
            self.feed.append(panel)
        if self.ready():
            actions = []
            if not item["active"]:
                actions = [("Renew session", "/renew")]
            elif (hint := item.get("suggestion")) and VALID.fullmatch(hint["name"]):
                panel = stack(
                    label("SAVED SKILL", "eyebrow"), label(clean(hint["text"]), "message", True)
                )
                panel.add_css_class("result")
                self.feed.append(panel)
                actions = [("Inspect skill", "/skill " + hint["name"])]
            elif cmd == "/audit":
                actions = [("Model safety", "/security")]
            elif cmd == "/status":
                actions = [("Revoke session", "/revoke"), ("Activity", "/audit")]
            elif cmd == "/files":
                actions = [("Review drafts", "/diff")]
                if "--allow-tests" in self.options:
                    actions.append(("Run tests", "/test"))
            elif cmd == "/alerts":
                actions = [
                    ("Incidents", "/incidents"),
                    ("Investigate", "/investigate"),
                    ("Triage alerts", "/run triage integrity"),
                ]
            elif cmd == "/incidents":
                actions = [("Top incident", "/incident"), ("Investigate", "/investigate")]
            elif cmd == "/skills":
                actions = [("Plan a brief", "/plan brief demo"), ("Current plan", "/plan")]
                if "--read-only" not in self.options:
                    actions.append(("Learn a skill", "/learn"))
            elif (
                cmd.split(" ")[0] in ("/step", "/plan", "/resume", "/run", "/solve")
                and "/resume runs" in item["status"]
            ):
                actions = [("One step", "/step"), ("Run remaining", "/resume")]
            if actions:
                self.feed.append(
                    row(
                        *(
                            button(name, lambda c=command: self.command(c), "outline")
                            for name, command in actions
                        )
                    )
                )

        def bottom():
            adj = self.scroll.get_vadjustment()
            adj.set_value(max(0, adj.get_upper() - adj.get_page_size()))
            return False

        GLib.timeout_add(45, bottom)

    def shutdown(self, *_):
        if self.exiting:
            return False
        drafts = self.prompt.get_text() or any(
            item["draft"] for key, item in self.threads.items() if key != self.current
        )
        if not self.exit_confirmed and (drafts or self.pending):
            body = stack(
                label("Quit KIN?", "title"),
                label("Unsent drafts will be lost and any running turn will stop.", wrap=True),
            )
            dialog = self.dialog("Quit KIN", body)

            def quit_now():
                self.exit_confirmed = True
                dialog.close()
                self.close()

            body.append(
                row(
                    expand(button("Stay", dialog.close, "outline")),
                    expand(button("Quit", quit_now, "primary")),
                )
            )
            return True
        self.exiting = True
        if self.review:
            self.review.close()
        if self.watch:
            self.watch.cancel()
        self.dead = True
        Gtk.StyleContext.remove_provider_for_display(self.get_display(), self.styles)
        self.backend.close()
        return False


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--persist", action="store_true")
    parser.add_argument("--semantic", action="store_true")
    parser.add_argument("--read-only", action="store_true")
    parser.add_argument("--report", action="append")
    parser.add_argument("--skill", action="append")
    parser.add_argument("--workspace")
    parser.add_argument("--allow-edits", action="store_true")
    parser.add_argument("--allow-tests", action="store_true")
    parser.parse_args()
    GLib.set_application_name("KIN Desktop")
    app = Gtk.Application(
        application_id="org.musubiresearch.Kin", flags=Gio.ApplicationFlags.NON_UNIQUE
    )
    app.connect("activate", lambda app: Desktop(app, sys.argv[1:]).present())
    return app.run([sys.argv[0]])


if __name__ == "__main__":
    sys.exit(main())
