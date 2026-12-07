"""GuardX - on-device adware hunter for Android (Kivy + pyjnius).

Scans every installed app's real APK files (the dex code) for ad-SDK
signatures, then cross-checks the traits adware needs to pop ads while no
app is visible: draw-over-apps, hidden launcher icon, boot start,
accessibility, device-admin, notification access, sideloaded install.
Removal goes through Android's own uninstall/permission screens
(Android does not let a normal app silently delete other apps).
"""
import threading
import zipfile

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.scrollview import ScrollView
from kivy.utils import get_color_from_hex as hx, platform

BG = "#000000"
Window.clearcolor = hx(BG)

# byte signatures of ad SDKs inside classes*.dex
SIGS = {
    b"com/applovin": "AppLovin", b"com/mbridge": "Mintegral",
    b"com/unity3d/ads": "UnityAds", b"com/vungle": "Vungle",
    b"com/startapp": "StartApp", b"com/inmobi": "InMobi",
    b"com/adcolony": "AdColony", b"com/chartboost": "Chartboost",
    b"com/ironsource": "IronSource", b"com/google/android/gms/ads": "AdMob",
    b"com/bytedance/sdk/openadsdk": "Pangle", b"com/facebook/ads": "MetaAds",
    b"com/appnext": "Appnext", b"com/airpush": "Airpush",
    b"com/leadbolt": "Leadbolt", b"com/revmob": "RevMob",
}
RISKY_SDKS = {"Airpush", "Leadbolt", "RevMob", "StartApp", "Appnext"}

if platform == "android":
    from jnius import autoclass
    Act = autoclass("org.kivy.android.PythonActivity").mActivity
    Intent = autoclass("android.content.Intent")
    Uri = autoclass("android.net.Uri")
    SecureS = autoclass("android.provider.Settings$Secure")


def sdk_hits(path):
    found = set()
    try:
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.startswith("classes") and n.endswith(".dex"):
                    data = z.read(n)
                    for sig, name in SIGS.items():
                        if sig in data:
                            found.add(name)
    except Exception:
        pass
    return found


def secure_list(key):
    try:
        v = SecureS.getString(Act.getContentResolver(), key)
        return [x.split("/")[0] for x in v.split(":")] if v else []
    except Exception:
        return []


def scan(progress):
    pm = Act.getPackageManager()
    appops = Act.getSystemService("appops")
    me = Act.getPackageName()
    acc = set(secure_list("enabled_accessibility_services"))
    nl = set(secure_list("enabled_notification_listeners"))
    admins = set()
    try:
        dpm = Act.getSystemService("device_policy")
        al = dpm.getActiveAdmins()
        for i in range(al.size()):
            admins.add(al.get(i).getPackageName())
    except Exception:
        pass

    pkgs = pm.getInstalledPackages(4096 | 4 | 2)  # permissions|services|receivers
    out, total = [], pkgs.size()
    for i in range(total):
        pi = pkgs.get(i)
        pkg = pi.packageName
        ai = pi.applicationInfo
        if pkg == me or ((ai.flags & 1) and not (ai.flags & 128)):
            continue  # skip our app and untouched system apps
        progress(i + 1, total, pkg)
        perms = set(pi.requestedPermissions or [])
        score, why = 0, []

        if "android.permission.SYSTEM_ALERT_WINDOW" in perms:
            try:
                allowed = appops.checkOpNoThrow(
                    "android:system_alert_window", ai.uid, pkg) == 0
            except Exception:
                allowed = False
            if allowed:
                score += 4
                why.append("can draw over other apps (popups on top of anything)")
        if pm.getLaunchIntentForPackage(pkg) is None:
            score += 3
            why.append("hidden: no launcher icon")
        if "android.permission.RECEIVE_BOOT_COMPLETED" in perms:
            score += 1
            why.append("starts itself at boot")
        if pkg in acc:
            score += 3
            why.append("accessibility service ON")
        if pkg in nl:
            score += 2
            why.append("reads/sends notifications")
        if pkg in admins:
            score += 3
            why.append("device admin (blocks uninstall)")
        if "android.permission.REQUEST_INSTALL_PACKAGES" in perms:
            score += 1
            why.append("can install other apps")
        try:
            inst = pm.getInstallerPackageName(pkg)
        except Exception:
            inst = None
        if inst not in ("com.android.vending", "com.google.android.packageinstaller"):
            score += 1
            why.append("sideloaded (not from Play Store)")

        hits = sdk_hits(ai.sourceDir)
        if hits:
            bad = hits & RISKY_SDKS
            score += 3 if bad else 1
            why.append("ad code inside: " + ", ".join(sorted(hits)))
        if score >= 4 and hits:
            score += 2  # ad code + dangerous traits together
        if score >= 4:
            label = str(pm.getApplicationLabel(ai))
            out.append(dict(pkg=pkg, label=label, score=score, why=why))
    out.sort(key=lambda d: -d["score"])
    return out


def _open(action, pkg=None):
    i = Intent(action)
    if pkg:
        i.setData(Uri.parse("package:" + pkg))
    Act.startActivity(i)



# ======================= UI =======================
from kivy.animation import Animation
from kivy.core.clipboard import Clipboard
from kivy.graphics import Color, Line, RoundedRectangle
from kivy.uix.behaviors import ButtonBehavior
from kivy.uix.popup import Popup
from kivy.utils import escape_markup

DNS_HOST = "dns.adguard-dns.com"
PAL = {  # (face, base/shadow)
    "green": ((0.10, 0.72, 0.36, 1), (0.03, 0.34, 0.15, 1)),
    "red": ((0.90, 0.20, 0.20, 1), (0.45, 0.05, 0.05, 1)),
}
CARD_BG = (0.102, 0.082, 0.208, 1)  # #1a1535


class WL(Label):
    """Wrapping label: never overflows, grows in height to fit its text."""
    def __init__(self, **kw):
        kw.setdefault("halign", "center")
        kw.setdefault("valign", "top")
        kw.setdefault("markup", True)
        super().__init__(size_hint_y=None, **kw)
        self.bind(width=lambda *_: setattr(self, "text_size", (self.width, None)))
        self.bind(texture_size=lambda *_: setattr(self, "height", self.texture_size[1] + dp(4)))


class Btn3D(ButtonBehavior, Label):
    def __init__(self, text, kind, cb, h=50, fs="14sp", **kw):
        super().__init__(text=text, bold=True, font_size=fs, size_hint_y=None,
                         height=dp(h), color=(1, 1, 1, 1), halign="center",
                         valign="middle", shorten=True, **kw)
        face, base = PAL[kind]
        with self.canvas.before:
            Color(*base)
            self._base = RoundedRectangle(radius=[dp(14)])
            Color(*face)
            self._face = RoundedRectangle(radius=[dp(14)])
            Color(1, 1, 1, 0.20)
            self._gloss = RoundedRectangle(radius=[dp(10)])
        self.bind(pos=self._draw, size=self._draw, state=self._draw)
        self.bind(width=lambda *_: setattr(self, "text_size", (self.width - dp(12), None)))
        self.bind(on_release=lambda *_: cb())

    def _draw(self, *_):
        d = dp(6)
        off = dp(2) if self.state == "down" else d  # pressed = sinks into its base
        x, y = self.pos
        w, h = self.size
        self._base.pos, self._base.size = (x, y), (w, h - dp(2))
        self._face.pos, self._face.size = (x, y + off), (w, h - d)
        self._gloss.pos = (x + dp(4), y + off + (h - d) * 0.52)
        self._gloss.size = (w - dp(8), (h - d) * 0.42)
        self.padding = [dp(6), 0, dp(6), off]


class Card(BoxLayout):
    def __init__(self, d, **kw):
        super().__init__(orientation="vertical", size_hint_y=None, padding=dp(12),
                         spacing=dp(8), opacity=0, **kw)
        self.bind(minimum_height=self.setter("height"))
        high = d["score"] >= 8
        edge = (0.90, 0.20, 0.20, 1) if high else (1, 0.69, 0.12, 1)
        tag = "ff4d4d" if high else "ffb020"
        with self.canvas.before:
            Color(*CARD_BG)
            self._bg = RoundedRectangle(radius=[dp(14)])
            Color(*edge)
            self._ln = Line(width=dp(1.4))
        self.bind(pos=self._upd, size=self._upd)

        p = d["pkg"]
        self.add_widget(WL(
            text=f"[b]{escape_markup(d['label'])}[/b]   [color={tag}]"
                 f"{'HIGH' if high else 'MEDIUM'} ({d['score']})[/color]\n"
                 f"[size=12sp][color=9a9ab0]{escape_markup(p)}[/color][/size]",
            halign="left", color=(1, 1, 1, 1), font_size="16sp"))
        self.add_widget(WL(text="\n".join("- " + escape_markup(w) for w in d["why"]),
                           halign="left", color=(0.82, 0.84, 0.88, 1), font_size="13sp"))
        row = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(8))
        row.add_widget(Btn3D("Uninstall", "red",
                             lambda: _open("android.intent.action.DELETE", p), h=50, fs="12sp"))
        row.add_widget(Btn3D("Overlay off", "green",
                             lambda: _open("android.settings.MANAGE_OVERLAY_PERMISSION", p),
                             h=50, fs="12sp"))
        row.add_widget(Btn3D("App info", "green",
                             lambda: _open("android.settings.APPLICATION_DETAILS_SETTINGS", p),
                             h=50, fs="12sp"))
        self.add_widget(row)
        Animation(opacity=1, d=0.35).start(self)

    def _upd(self, *_):
        self._bg.pos, self._bg.size = self.pos, self.size
        self._ln.rounded_rectangle = (self.x, self.y, self.width, self.height, dp(14))


class GuardX(App):
    def build(self):
        self.title = "GuardX"
        root = BoxLayout(orientation="vertical", padding=dp(14), spacing=dp(10))
        root.add_widget(WL(text="[b][color=2bd46b]Guard[/color]X[/b]", font_size="34sp",
                           color=(1, 1, 1, 1)))
        root.add_widget(WL(text="adware hunter", font_size="14sp", color=(0.6, 0.62, 0.7, 1)))
        self.status = WL(text="Tap scan to check the code and permissions of every app.",
                         font_size="14sp", color=(0.82, 0.84, 0.88, 1))
        root.add_widget(self.status)
        self.scanbtn = Btn3D("SCAN WHOLE PHONE", "green", self.start, h=58, fs="17sp")
        root.add_widget(self.scanbtn)
        root.add_widget(Btn3D("BLOCK ADS NETWORK-WIDE", "green", self.dns, h=54, fs="15sp"))
        self.list = BoxLayout(orientation="vertical", size_hint_y=None, spacing=dp(12),
                              padding=[0, dp(4), 0, dp(8)])
        self.list.bind(minimum_height=self.list.setter("height"))
        sv = ScrollView(do_scroll_x=False, bar_width=dp(3), bar_color=(0.10, 0.72, 0.36, 1))
        sv.add_widget(self.list)
        root.add_widget(sv)
        root.add_widget(WL(text="[b]GuardX - Stay clean[/b]", font_size="13sp",
                           color=(0.10, 0.72, 0.36, 1)))
        return root

    # ---- Private DNS: shown until the user closes it, settings open only on tap ----
    def dns(self):
        sv = ScrollView(do_scroll_x=False)
        inner = BoxLayout(orientation="vertical", size_hint_y=None, spacing=dp(12),
                          padding=[dp(4), dp(4)])
        inner.bind(minimum_height=inner.setter("height"))
        inner.add_widget(WL(
            text="Your private DNS hostname:", font_size="15sp", color=(1, 1, 1, 1)))
        hostbox = BoxLayout(size_hint_y=None, height=dp(70), padding=dp(8))
        with hostbox.canvas.before:
            Color(0, 0, 0, 1)
            bg = RoundedRectangle(radius=[dp(12)])
            Color(0.10, 0.72, 0.36, 1)
            ln = Line(width=dp(1.6))

        def upd(*_):
            bg.pos, bg.size = hostbox.pos, hostbox.size
            ln.rounded_rectangle = (hostbox.x, hostbox.y, hostbox.width, hostbox.height, dp(12))
        hostbox.bind(pos=upd, size=upd)
        hl = Label(text=DNS_HOST, bold=True, font_size="19sp", color=(0.17, 0.83, 0.42, 1),
                   halign="center", valign="middle")
        hl.bind(size=lambda w, s: setattr(w, "text_size", (s[0], s[1])))
        hostbox.add_widget(hl)
        inner.add_widget(hostbox)
        inner.add_widget(WL(
            text="[b]How to set it:[/b]\n"
                 "1. Tap [b]Copy hostname[/b]\n"
                 "2. Tap [b]Open network settings[/b]\n"
                 "3. Find [b]Private DNS[/b] (often under Network & internet, or "
                 "Connections > More connection settings; you can also search "
                 "'Private DNS' in Settings)\n"
                 "4. Pick [b]Private DNS provider hostname[/b], paste the hostname, Save\n\n"
                 "This blocks ad domains on Wi-Fi and mobile data for every app. "
                 "Needs Android 9 or newer.",
            halign="left", font_size="14sp", color=(0.82, 0.84, 0.88, 1)))
        sv.add_widget(inner)

        content = BoxLayout(orientation="vertical", spacing=dp(10), padding=dp(10))
        content.add_widget(sv)
        copy = Btn3D("Copy hostname", "green", lambda: do_copy(), h=50)

        def do_copy():
            try:
                Clipboard.copy(DNS_HOST)
                copy.text = "Copied!"
            except Exception:
                copy.text = "Copy failed - type it in"
        content.add_widget(copy)
        content.add_widget(Btn3D("Open network settings", "green",
                                 lambda: self._net(), h=50))
        pop = Popup(title="Private DNS", title_color=(0.17, 0.83, 0.42, 1),
                    content=content, size_hint=(0.94, 0.9), auto_dismiss=False,
                    background="", background_color=(0.03, 0.03, 0.06, 1),
                    separator_color=(0.10, 0.72, 0.36, 1))
        content.add_widget(Btn3D("Close", "red", pop.dismiss, h=46))
        pop.open()

    def _net(self):
        if platform == "android":
            try:
                _open("android.settings.WIRELESS_SETTINGS")
            except Exception:
                pass

    def start(self):
        if platform != "android":
            self.status.text = "Run this on Android."
            return
        self.scanbtn.disabled = True
        self.list.clear_widgets()
        threading.Thread(target=self.work, daemon=True).start()

    def work(self):
        def prog(i, n, p):
            Clock.schedule_once(lambda dt: setattr(
                self.status, "text", f"Scanning {i}/{n}\n[size=12sp]{escape_markup(p)}[/size]"))
        try:
            res = scan(prog)
        except Exception as e:
            msg = escape_markup(str(e))
            Clock.schedule_once(lambda dt: setattr(self.status, "text", "Error: " + msg))
            Clock.schedule_once(lambda dt: setattr(self.scanbtn, "disabled", False))
            return
        Clock.schedule_once(lambda dt: self.show(res))

    def show(self, res):
        self.scanbtn.disabled = False
        self.status.text = (f"[b]{len(res)}[/b] suspicious app(s) found" if res
                            else "Clean: nothing suspicious found.")
        for d in res:
            self.list.add_widget(Card(d))


if __name__ == "__main__":
    GuardX().run()
