"""
HashGuard GUI - CustomTkinter dashboard
Run:  pip install customtkinter
      py hashguard_gui.py
"""
import hashlib
import html
import re
import secrets
import string
import webbrowser
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox

import customtkinter as ctk

# ----------------------------------------------------------------- core logic
COMMON_WORDS = ["password", "passw0rd", "qwerty", "admin", "letmein", "welcome",
                "iloveyou", "monkey", "dragon", "login", "123456", "abc123"]
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o",
                      "$": "s", "5": "s", "7": "t"})
ALGOS = ["sha256", "sha512", "sha1", "md5", "sha3_256", "blake2b"]


def password_strength(pw: str):
    """Return (strength 0-100, list of reasons)."""
    reasons = []
    if not pw:
        return 0, ["Empty password"]

    score = min(len(pw), 16) * 4
    classes = sum([any(c.islower() for c in pw), any(c.isupper() for c in pw),
                   any(c.isdigit() for c in pw),
                   any(c in string.punctuation for c in pw)])
    score += classes * 9

    if len(pw) < 8:
        reasons.append("too short")
    norm = pw.lower().translate(LEET)
    if any(w in norm for w in COMMON_WORDS):
        score = min(score, 25)
        reasons.append("contains a common word/pattern")
    if re.fullmatch(r"[A-Za-z]+\d{1,4}[^\w\s]?", pw):
        score -= 15
        reasons.append("predictable pattern (Word + digits + symbol)")
    if re.search(r"(012|123|234|345|456|567|678|789|abc|bcd|cde)", pw.lower()):
        score -= 15
        reasons.append("sequential characters")
    if re.search(r"(.)\1{2,}", pw):
        score -= 15
        reasons.append("repeated characters")

    return max(0, min(100, score)), reasons


def level_from_strength(s: int) -> str:
    return "high" if s < 40 else "medium" if s < 70 else "low"


def hash_file(path: str, algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_password(n: int = 16) -> str:
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*-_=+?"]
    pw = [secrets.choice(p) for p in pools]
    allc = "".join(pools)
    pw += [secrets.choice(allc) for _ in range(n - len(pw))]
    secrets.SystemRandom().shuffle(pw)
    return "".join(pw)


# ------------------------------------------------------------------- styling
COLORS = {"high": "#d63a3a", "medium": "#e07b22", "low": "#2e9a4a", "info": "#2f6fe0"}
LABELS = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
BG, PANEL, HEADER = "#14161a", "#22252b", "#1f2229"


# ------------------------------------------------------------------ HTML export
def build_html(entries, generated):
    c = {k: sum(1 for e in entries if e["level"] == k) for k in ("high", "medium", "low")}
    rows = ""
    for e in entries:
        rows += (f'<div class="row {e["level"]}"><div><b>{LABELS[e["level"]]}</b> '
                 f'{html.escape(e["title"])}<br><small>Reason: {html.escape(e["reason"])} '
                 f'&bull; Action: {html.escape(e["action"])}</small></div>'
                 f'<span class="score {e["level"]}">SCORE: {e["score"]}</span></div>')
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>HashGuard Report</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:0;padding:24px;background:#f3f4f6;color:#222}}
.hdr{{background:#22252b;color:#fff;padding:20px 24px;border-radius:6px}}
.hdr h1{{margin:6px 0 4px;font-size:26px}} .hdr small{{color:#bbb}}
.tag{{background:#2447c8;padding:3px 10px;border-radius:4px;font-size:12px;font-weight:bold}}
.cards{{display:flex;gap:14px;margin:16px 0}}
.card{{flex:1;color:#fff;padding:16px;border-radius:8px}}
.card b{{font-size:34px;display:block}}
.info{{background:#2f6fe0}} .high{{background:#d63a3a}} .medium{{background:#e07b22}} .low{{background:#2e9a4a}}
h3{{margin:18px 0 8px}}
.row{{display:flex;justify-content:space-between;align-items:center;background:#fff;
border-left:6px solid;padding:12px 16px;margin-bottom:10px;border-radius:4px}}
.row.high{{border-color:#d63a3a;background:#fff}} .row.medium{{border-color:#e07b22;background:#fff}}
.row.low{{border-color:#2e9a4a;background:#fff}}
.score{{color:#fff;padding:10px 22px;font-weight:bold;border-radius:4px;white-space:nowrap}}
@media print{{body{{background:#fff}}}}
</style></head><body>
<div class="hdr"><span class="tag">HASHGUARD</span><h1>HashGuard Security Report</h1>
<small>Generated: {generated}</small></div>
<div class="cards">
<div class="card info"><b>{len(entries)}</b>ITEMS CHECKED</div>
<div class="card high"><b>{c['high']}</b>HIGH RISK</div>
<div class="card medium"><b>{c['medium']}</b>MEDIUM RISK</div>
<div class="card low"><b>{c['low']}</b>LOW RISK</div></div>
<h3>FLAGGED ENTRIES</h3>{rows or '<p>No entries.</p>'}
</body></html>"""


# ------------------------------------------------------------------------- GUI
class HashGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title("HashGuard")
        self.geometry("1120x720")
        self.minsize(980, 620)
        self.configure(fg_color=BG)
        self.entries = []
        self._build_header()

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=18, pady=(0, 18))
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        self._build_cards(body)
        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", padx=(14, 0))
        self._build_controls(right)
        self._build_list(right)
        self.refresh()

    # --- logo: shield with a hash sign
    def _logo(self, parent):
        cv = tk.Canvas(parent, width=72, height=84, bg=HEADER, highlightthickness=0)
        outer = [(36, 4), (66, 15), (66, 43), (57, 62), (36, 79), (15, 62), (6, 43), (6, 15)]
        cx, cy, k = 36, 42, 0.80
        inner = [(cx + (x - cx) * k, cy + (y - cy) * k) for x, y in outer]
        cv.create_polygon(outer, fill="#3b82f6", outline="#9cc2ff", width=2)
        cv.create_polygon(inner, fill="#1e3fae", outline="")
        cv.create_text(36, 42, text="#", fill="white", font=("Segoe UI", 30, "bold"))
        return cv

    # --- layout
    def _build_header(self):
        f = ctk.CTkFrame(self, fg_color=HEADER, corner_radius=8)
        f.pack(fill="x", padx=18, pady=(18, 12))
        self._logo(f).pack(side="left", padx=(20, 8), pady=14)
        box = ctk.CTkFrame(f, fg_color="transparent")
        box.pack(side="left", pady=12, padx=8)
        ctk.CTkLabel(box, text=" HASHGUARD ", font=("Segoe UI", 11, "bold"), fg_color="#2447c8",
                     corner_radius=4).pack(anchor="w")
        ctk.CTkLabel(box, text="Security Report", font=("Segoe UI", 28, "bold")).pack(anchor="w")
        self.sub = ctk.CTkLabel(box, text="", font=("Segoe UI", 12), text_color="#aab")
        self.sub.pack(anchor="w")

    def _build_cards(self, parent):
        col = ctk.CTkFrame(parent, fg_color="transparent", width=250)
        col.grid(row=0, column=0, sticky="ns")
        col.grid_propagate(False)
        self.card_nums = {}
        spec = [("total", "ITEMS CHECKED", COLORS["info"]), ("high", "HIGH RISK", COLORS["high"]),
                ("medium", "MEDIUM RISK", COLORS["medium"]), ("low", "LOW RISK", COLORS["low"])]
        for key, text, color in spec:
            card = ctk.CTkFrame(col, fg_color=color, corner_radius=12, height=112)
            card.pack(fill="x", pady=(0, 12))
            card.pack_propagate(False)
            n = ctk.CTkLabel(card, text="0", font=("Segoe UI", 44, "bold"))
            n.pack(anchor="w", padx=20, pady=(12, 0))
            ctk.CTkLabel(card, text=text, font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=20)
            self.card_nums[key] = n

    def _build_controls(self, parent):
        f = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=10)
        f.pack(fill="x")
        r1 = ctk.CTkFrame(f, fg_color="transparent")
        r1.pack(fill="x", padx=12, pady=(12, 6))
        self.pw = ctk.CTkEntry(r1, placeholder_text="Type a password to check...", height=38)
        self.pw.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.pw.bind("<Return>", lambda _e: self.check_password())
        ctk.CTkButton(r1, text="Check strength", width=130, height=38,
                      command=self.check_password).pack(side="left", padx=4)
        ctk.CTkButton(r1, text="Generate", width=100, height=38, fg_color="#3a3f4a",
                      hover_color="#4a505c", command=self.gen).pack(side="left", padx=4)

        r2 = ctk.CTkFrame(f, fg_color="transparent")
        r2.pack(fill="x", padx=12, pady=(0, 12))
        self.algo = ctk.CTkOptionMenu(r2, values=ALGOS, width=110, height=34)
        self.algo.pack(side="left", padx=(0, 8))
        ctk.CTkButton(r2, text="Hash file", width=110, height=34,
                      command=self.do_hash).pack(side="left", padx=4)
        ctk.CTkButton(r2, text="Verify file", width=110, height=34,
                      command=self.do_verify).pack(side="left", padx=4)
        ctk.CTkButton(r2, text="Clear", width=80, height=34, fg_color="#3a3f4a",
                      hover_color="#4a505c", command=self.clear).pack(side="right", padx=4)
        ctk.CTkButton(r2, text="Export report", width=130, height=34, fg_color="#2e9a4a",
                      hover_color="#247a3b", command=self.export).pack(side="right", padx=4)

    def _build_list(self, parent):
        ctk.CTkLabel(parent, text="FLAGGED ENTRIES", font=("Segoe UI", 14, "bold")).pack(
            anchor="w", padx=6, pady=(14, 2))
        self.listbox = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        self.listbox.pack(fill="both", expand=True)

    # --- rendering
    def refresh(self):
        self.sub.configure(text=f"Generated: {datetime.now():%Y-%m-%d %H:%M:%S}  \u2022  "
                                f"Scan scope: this session")
        counts = {k: sum(1 for e in self.entries if e["level"] == k) for k in ("high", "medium", "low")}
        self.card_nums["total"].configure(text=str(len(self.entries)))
        for k, v in counts.items():
            self.card_nums[k].configure(text=str(v))
        for w in self.listbox.winfo_children():
            w.destroy()
        if not self.entries:
            ctk.CTkLabel(self.listbox, text="Nothing checked yet. Use the buttons above.",
                         text_color="#889").pack(pady=30)
        for e in reversed(self.entries):
            self._row(e)

    def _row(self, e):
        col = COLORS[e["level"]]
        row = ctk.CTkFrame(self.listbox, fg_color=PANEL, corner_radius=8)
        row.pack(fill="x", pady=5, padx=2)
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkFrame(row, fg_color=col, width=6, height=1, corner_radius=0).grid(
            row=0, column=0, sticky="ns")
        txt = ctk.CTkFrame(row, fg_color="transparent", height=1)
        txt.grid(row=0, column=1, sticky="ew", padx=14, pady=10)
        ctk.CTkLabel(txt, text=f"\u25b2 {LABELS[e['level']]}   {e['title']}",
                     font=("Segoe UI", 14, "bold"), anchor="w").pack(fill="x")
        ctk.CTkLabel(txt, text=f"Reason: {e['reason']}\nAction: {e['action']}",
                     font=("Segoe UI", 12), text_color="#b8bcc6", anchor="w", justify="left",
                     wraplength=470).pack(fill="x", pady=(2, 0))
        ctk.CTkLabel(row, text=f"SCORE: {e['score']}", fg_color=col, corner_radius=6,
                     font=("Segoe UI", 13, "bold"), width=120, height=38).grid(
            row=0, column=2, padx=14)

    def add(self, title, level, reason, action, score):
        self.entries.append(dict(title=title, level=level, reason=reason,
                                 action=action, score=score))
        self.refresh()

    # --- actions
    def check_password(self):
        pw = self.pw.get()
        s, why = password_strength(pw)
        lvl = level_from_strength(s)
        action = {"high": "Change it now", "medium": "Make it longer/more random",
                  "low": "Looks good"}[lvl]
        self.add(f"Password ({len(pw)} chars)", lvl,
                 ", ".join(why) if why else "no weaknesses found", action, s)

    def gen(self):
        self.pw.delete(0, "end")
        self.pw.insert(0, generate_password())
        self.check_password()

    def do_hash(self):
        path = filedialog.askopenfilename(title="Choose a file to hash")
        if not path:
            return
        algo = self.algo.get()
        try:
            digest = hash_file(path, algo)
        except OSError as ex:
            messagebox.showerror("HashGuard", f"Could not read file:\n{ex}")
            return
        self.clipboard_clear()
        self.clipboard_append(digest)
        self.add(path.split("/")[-1].split("\\")[-1], "low",
                 f"{algo.upper()}: {digest}", "Hash copied to clipboard", 100)

    def do_verify(self):
        path = filedialog.askopenfilename(title="Choose a file to verify")
        if not path:
            return
        expected = ctk.CTkInputDialog(text="Paste the expected hash:", title="Verify file").get_input()
        if not expected:
            return
        expected = expected.strip().lower()
        algo = self.algo.get()
        try:
            actual = hash_file(path, algo)
        except OSError as ex:
            messagebox.showerror("HashGuard", f"Could not read file:\n{ex}")
            return
        name = path.split("/")[-1].split("\\")[-1]
        if actual == expected:
            self.add(name, "low", f"{algo.upper()} hash matches", "File is intact", 100)
        else:
            self.add(name, "high", f"{algo.upper()} hash mismatch - file modified or wrong algorithm",
                     "Do not trust this file; re-download", 0)

    def clear(self):
        self.entries.clear()
        self.refresh()

    def export(self):
        if not self.entries:
            messagebox.showinfo("HashGuard", "Nothing to export yet.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".html", initialfile="hashguard_report.html",
                                            filetypes=[("HTML report", "*.html")])
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(build_html(self.entries, f"{datetime.now():%Y-%m-%d %H:%M:%S}"))
        webbrowser.open(path)


if __name__ == "__main__":
    HashGuardApp().mainloop()
