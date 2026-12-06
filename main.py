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

BG, CARD, GREEN, TEAL, RED = "#f4f7f6", "#ffffff", "#1faa59", "#12a4a0", "#d64545"
INK, NAVY = "#111111", "#1a1535"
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


class Btn(Button):
    def __init__(self, text, color, cb, **kw):
        super().__init__(text=text, size_hint_y=None, height=dp(40), bold=True,
                         background_normal="", background_color=hx(color),
                         color=(1, 1, 1, 1), **kw)
        self.bind(on_release=lambda *_: cb())


class Card(BoxLayout):
    def __init__(self, d, **kw):
        super().__init__(orientation="vertical", size_hint_y=None, padding=dp(10),
                         spacing=dp(6), **kw)
        sev = "HIGH" if d["score"] >= 8 else "MEDIUM"
        col = RED if sev == "HIGH" else "#e0a100"
        t = Label(text=f"[b]{d['label']}[/b]   [color={col}]{sev} ({d['score']})[/color]\n"
                       f"[size=12sp]{d['pkg']}[/size]", markup=True, color=hx(INK),
                  size_hint_y=None, height=dp(42), halign="left")
        t.bind(size=lambda w, s: setattr(w, "text_size", (s[0], None)))
        r = Label(text="\n".join("• " + w for w in d["why"]), color=hx("#333333"),
                  size_hint_y=None, height=dp(18 * len(d["why"]) + 6), halign="left",
                  font_size="13sp")
        r.bind(size=lambda w, s: setattr(w, "text_size", (s[0], None)))
        row = BoxLayout(size_hint_y=None, height=dp(40), spacing=dp(6))
        p = d["pkg"]
        row.add_widget(Btn("Uninstall", RED, lambda: _open("android.intent.action.DELETE", p)))
        row.add_widget(Btn("Overlay off", TEAL,
                           lambda: _open("android.settings.MANAGE_OVERLAY_PERMISSION", p)))
        row.add_widget(Btn("App info", NAVY,
                           lambda: _open("android.settings.APPLICATION_DETAILS_SETTINGS", p)))
        for w in (t, r, row):
            self.add_widget(w)
        self.height = dp(20 + 42 + 18 * len(d["why"]) + 6 + 40 + 18)


class GuardX(App):
    def build(self):
        self.title = "GuardX"
        root = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(8))
        root.add_widget(Label(text="[b]GuardX[/b]  adware hunter", markup=True,
                              font_size="22sp", color=hx(NAVY), size_hint_y=None,
                              height=dp(44)))
        self.status = Label(text="Tap scan. Checks code + permissions of every app.",
                            color=hx("#444444"), size_hint_y=None, height=dp(36))
        root.add_widget(self.status)
        self.scanbtn = Btn("SCAN WHOLE PHONE", GREEN, self.start)
        root.add_widget(self.scanbtn)
        root.add_widget(Btn("Block ads network-wide (Private DNS)", TEAL, self.dns))
        self.list = BoxLayout(orientation="vertical", size_hint_y=None, spacing=dp(10))
        self.list.bind(minimum_height=self.list.setter("height"))
        sv = ScrollView()
        sv.add_widget(self.list)
        root.add_widget(sv)
        root.add_widget(Label(text="[b]GuardX - Stay clean[/b]", markup=True,
                              color=hx(NAVY), size_hint_y=None, height=dp(28)))
        return root

    def dns(self):
        if platform != "android":
            return
        self.status.text = "Open Private DNS, choose 'hostname', enter: dns.adguard-dns.com"
        _open("android.settings.WIRELESS_SETTINGS")

    def start(self):
        if platform != "android":
            self.status.text = "Run this on Android."
            return
        self.scanbtn.disabled = True
        self.list.clear_widgets()
        threading.Thread(target=self.work, daemon=True).start()

    def work(self):
        def prog(i, n, p):
            Clock.schedule_once(lambda dt: setattr(self.status, "text", f"{i}/{n}  {p}"))
        try:
            res = scan(prog)
        except Exception as e:
            res, err = [], str(e)
            Clock.schedule_once(lambda dt: setattr(self.status, "text", "Error: " + err))
            Clock.schedule_once(lambda dt: setattr(self.scanbtn, "disabled", False))
            return
        Clock.schedule_once(lambda dt: self.show(res))

    def show(self, res):
        self.scanbtn.disabled = False
        self.status.text = (f"{len(res)} suspicious app(s) found" if res
                            else "Clean: nothing suspicious found.")
        for d in res:
            c = Card(d)
            self.list.add_widget(c)


if __name__ == "__main__":
    GuardX().run()
