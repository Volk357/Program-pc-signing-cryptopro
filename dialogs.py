"""
Диалоговые окна: выбор сертификата, проверка подписи,
массовая проверка, история, диагностика.
"""

import os
import platform
import sys
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Dict, List, Optional

from config import (
    APP_NAME, APP_VERSION, logger, _BASE_DIR,
    LOG_FILE, DEBUG_LOG_FILE, CONFIG_FILE, HISTORY_FILE,
    check_cert_expiry, AppConfig,
    get_org_name, get_support_contacts,
)
from widgets import enable_clipboard_for_entry, enable_clipboard_for_text

# Эти объекты инициализируются в app.py и передаются через set_globals()
_crypto_signer = None
_signing_history = None

# Опциональный Drag & Drop
try:
    import windnd  # type: ignore
    HAS_DND = True
except ImportError:
    HAS_DND = False


def set_globals(crypto_signer, signing_history):
    """Устанавливает глобальные ссылки на signer и history (вызывается из app.py)."""
    global _crypto_signer, _signing_history
    _crypto_signer = crypto_signer
    _signing_history = signing_history

class _CertificateSelectDialog(tk.Toplevel):

    _STORE_LABELS = {
        "CurrentUser\\My": "Личное (польз.)",
        "LocalMachine\\My": "Личное (комп.)",
        "CurrentUser\\Root": "Корневые (польз.)",
        "LocalMachine\\Root": "Корневые (комп.)",
        "CurrentUser\\CA": "Промежут. (польз.)",
        "LocalMachine\\CA": "Промежут. (комп.)",
        "CurrentUser\\TrustedPeople": "Доверен. (польз.)",
        "LocalMachine\\TrustedPeople": "Доверен. (комп.)",
        "uMy": "Личное (польз.)", "lMy": "Личное (комп.)",
        "uRoot": "Корневые (польз.)", "lRoot": "Корневые (комп.)",
        "uCA": "Промежут. (польз.)", "lCA": "Промежут. (комп.)",
        "uTrustedPeople": "Доверен. (польз.)",
        "lTrustedPeople": "Доверен. (комп.)",
    }

    def __init__(self, parent, config=None):
        super().__init__(parent)
        self.title("Выбор сертификата УКЭП")
        self.result = None
        self._config = config or AppConfig()
        self._all_certs = []  # type: List[Dict]
        self.transient(parent)
        self.grab_set()

        w, h = 860, 620
        x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        self.geometry("%dx%d+%d+%d" % (w, h, x, y))
        self.resizable(True, True)
        self.minsize(620, 450)

        self._filter_key_var = tk.BooleanVar(
            value=self._config.filter_private_key_only)
        self._filter_valid_var = tk.BooleanVar(
            value=self._config.filter_valid_only)

        self._build_ui()
        self._load_certificates()

    def _build_ui(self):
        main = ttk.Frame(self, padding="12")
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="Выберите сертификат для подписания",
                  font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 6))

        # Фильтры
        filter_fr = ttk.Frame(main)
        filter_fr.pack(fill=tk.X, pady=(0, 6))
        ttk.Checkbutton(filter_fr, text="Только с приватным ключом",
                        variable=self._filter_key_var,
                        command=self._apply_filter).pack(
            side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(filter_fr, text="Только действующие",
                        variable=self._filter_valid_var,
                        command=self._apply_filter).pack(side=tk.LEFT)

        # Таблица
        tree_frame = ttk.Frame(main)
        tree_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 6))

        cols = ("subject", "thumbprint", "valid_to", "store", "status")
        self.cert_tree = ttk.Treeview(
            tree_frame, columns=cols, show="headings", height=10)
        self.cert_tree.heading("subject", text="Владелец")
        self.cert_tree.heading("thumbprint", text="Отпечаток (SHA1)")
        self.cert_tree.heading("valid_to", text="Действителен до")
        self.cert_tree.heading("store", text="Хранилище")
        self.cert_tree.heading("status", text="Статус")
        self.cert_tree.column("subject", width=230)
        self.cert_tree.column("thumbprint", width=160)
        self.cert_tree.column("valid_to", width=110)
        self.cert_tree.column("store", width=110)
        self.cert_tree.column("status", width=100)

        self.cert_tree.tag_configure("expired", foreground="#CC0000")
        self.cert_tree.tag_configure("expiring", foreground="#CC6600")
        self.cert_tree.tag_configure("ok", foreground="#006600")

        vsb = ttk.Scrollbar(
            tree_frame, orient=tk.VERTICAL,
            command=self.cert_tree.yview)
        self.cert_tree.configure(yscrollcommand=vsb.set)
        self.cert_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.cert_tree.bind("<Double-1>", lambda e: self._on_ok())

        # Статус
        self.status_var = tk.StringVar(value="Загрузка...")
        ttk.Label(main, textvariable=self.status_var,
                  font=("Segoe UI", 8), foreground="#666").pack(
            anchor=tk.W, pady=(0, 6))

        # Ручной ввод
        manual_frame = ttk.LabelFrame(
            main, text="Или введите отпечаток вручную", padding="6")
        manual_frame.pack(fill=tk.X, pady=(0, 6))
        self.manual_thumb_var = tk.StringVar()
        me = ttk.Entry(manual_frame, textvariable=self.manual_thumb_var,
                       width=50, font=("Consolas", 10))
        me.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        enable_clipboard_for_entry(me)
        ttk.Label(manual_frame, text="SHA1 hex",
                  font=("Segoe UI", 8), foreground="#888").pack(side=tk.LEFT)

        # PIN
        pin_frame = ttk.Frame(main)
        pin_frame.pack(fill=tk.X, pady=(0, 10))
        ttk.Label(pin_frame, text="PIN токена (если требуется):",
                  font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(0, 8))
        self.pin_var = tk.StringVar()
        pe = ttk.Entry(pin_frame, textvariable=self.pin_var,
                       width=20, show="*")
        pe.pack(side=tk.LEFT)
        enable_clipboard_for_entry(pe)
        ttk.Label(pin_frame, text="(пусто — не нужен)",
                  font=("Segoe UI", 8), foreground="#888").pack(
            side=tk.LEFT, padx=(8, 0))

        # Кнопки
        btn_frame = ttk.Frame(main)
        btn_frame.pack(fill=tk.X)
        ttk.Button(btn_frame, text="Обновить",
                   command=self._load_certificates).pack(
            side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_frame, text="Отмена",
                   command=self._on_cancel).pack(
            side=tk.RIGHT, padx=(8, 0))
        ttk.Button(btn_frame, text="Подписать",
                   command=self._on_ok,
                   style="Accent.TButton").pack(side=tk.RIGHT)

        self.bind("<Return>", lambda e: self._on_ok())
        self.bind("<Escape>", lambda e: self._on_cancel())

    def _load_certificates(self):
        for item in self.cert_tree.get_children():
            self.cert_tree.delete(item)
        self.status_var.set("Загрузка сертификатов...")
        self.update_idletasks()
        self._all_certs = _crypto_signer.get_certificates()
        self._apply_filter()

    def _apply_filter(self):
        for item in self.cert_tree.get_children():
            self.cert_tree.delete(item)

        shown = 0
        last_thumb = self._config.last_thumbprint
        select_iid = None

        for cert in self._all_certs:
            has_key = cert.get("has_private_key", "").lower() == "true"
            if self._filter_key_var.get() and not has_key:
                continue

            valid_to_str = cert.get("valid_to", "")
            days_left, expiry_warn = check_cert_expiry(valid_to_str)

            if (self._filter_valid_var.get()
                    and days_left is not None and days_left < 0):
                continue

            subject = cert.get("subject", "---")
            if has_key:
                subject = "* " + subject

            raw_store = cert.get("store", "")
            store_label = self._STORE_LABELS.get(
                raw_store, raw_store or "---")

            if days_left is not None and days_left < 0:
                tag = "expired"
                status = "ИСТЁК"
            elif expiry_warn:
                tag = "expiring"
                status = expiry_warn
            else:
                tag = "ok"
                status = "OK"

            iid = self.cert_tree.insert("", tk.END, values=(
                subject, cert.get("thumbprint", "---"), valid_to_str,
                store_label, status), tags=(tag,))
            shown += 1

            if last_thumb and cert.get("thumbprint", "") == last_thumb:
                select_iid = iid

        if not self._all_certs:
            self.status_var.set(
                "Сертификаты не найдены. Проверьте токен и установку.")
        else:
            self.status_var.set(
                "Показано: %d из %d  |  %s"
                % (shown, len(self._all_certs),
                   _crypto_signer.get_mode_description()))

        children = self.cert_tree.get_children()
        if select_iid:
            self.cert_tree.selection_set(select_iid)
            self.cert_tree.focus(select_iid)
            self.cert_tree.see(select_iid)
        elif children:
            self.cert_tree.selection_set(children[0])
            self.cert_tree.focus(children[0])

    def _on_ok(self):
        pin = self.pin_var.get().strip() or None
        manual = self.manual_thumb_var.get().strip().replace(" ", "")
        if manual:
            if len(manual) < 10:
                messagebox.showwarning(
                    "Отпечаток",
                    "Слишком короткий. Нужен SHA1 (40 символов).",
                    parent=self)
                return
            self.result = {
                "thumbprint": manual,
                "subject": "(введён вручную)", "pin": pin}
            self._save_filter()
            self.destroy()
            return

        sel = self.cert_tree.selection()
        if not sel:
            messagebox.showwarning(
                "Сертификат",
                "Выберите сертификат или введите отпечаток.", parent=self)
            return
        values = self.cert_tree.item(sel[0], "values")

        # Предупреждение об истёкшем / истекающем сертификате
        if len(values) > 4:
            status = values[4]
            if "ИСТЁК" == status:
                if not messagebox.askyesno(
                    "Сертификат истёк",
                    "Этот сертификат ИСТЁК.\n"
                    "Подпись может быть недействительной.\n\n"
                    "Продолжить?", parent=self):
                    return
            elif "Истекает" in status:
                messagebox.showwarning(
                    "Внимание",
                    "Сертификат скоро истечёт: %s\n"
                    "Рекомендуется обновить." % status, parent=self)

        self.result = {
            "thumbprint": values[1],
            "subject": values[0],
            "valid_to": values[2] if len(values) > 2 else "",
            "store": values[3] if len(values) > 3 else "",
            "pin": pin,
        }
        self._save_filter()
        self.destroy()

    def _save_filter(self):
        self._config.filter_private_key_only = self._filter_key_var.get()
        self._config.filter_valid_only = self._filter_valid_var.get()

    def _on_cancel(self):
        self.result = None
        self.destroy()


# =============================================================================
# ДИАЛОГ ПРОВЕРКИ ПОДПИСИ (v4.0)
# =============================================================================

class _VerifyDialog(tk.Toplevel):

    def __init__(self, parent):
        super().__init__(parent)
        self.title("Проверка электронной подписи")
        self.transient(parent)
        self.grab_set()
        w, h = 640, 460
        x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        self.geometry("%dx%d+%d+%d" % (w, h, x, y))
        self.resizable(True, True)
        self.minsize(500, 350)
        self._build_ui()

    def _build_ui(self):
        main = ttk.Frame(self, padding="12")
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="Проверка электронной подписи",
                  font=("Segoe UI", 11, "bold")).pack(
            anchor=tk.W, pady=(0, 10))

        file_fr = ttk.LabelFrame(
            main, text="Файлы для проверки", padding="8")
        file_fr.pack(fill=tk.X, pady=(0, 8))

        r1 = ttk.Frame(file_fr)
        r1.pack(fill=tk.X, pady=(0, 4))
        ttk.Label(r1, text="Оригинал:", width=12).pack(side=tk.LEFT)
        self._orig_var = tk.StringVar()
        ttk.Entry(r1, textvariable=self._orig_var,
                  state="readonly").pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        ttk.Button(r1, text="...", width=3,
                   command=self._browse_orig).pack(side=tk.RIGHT)

        r2 = ttk.Frame(file_fr)
        r2.pack(fill=tk.X)
        ttk.Label(r2, text="Подпись (.sig):", width=12).pack(side=tk.LEFT)
        self._sig_var = tk.StringVar()
        ttk.Entry(r2, textvariable=self._sig_var,
                  state="readonly").pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        ttk.Button(r2, text="...", width=3,
                   command=self._browse_sig).pack(side=tk.RIGHT)

        ttk.Button(main, text="Проверить подпись",
                   command=self._verify,
                   style="Accent.TButton").pack(
            anchor=tk.W, pady=(0, 8))

        res_fr = ttk.LabelFrame(main, text="Результат", padding="8")
        res_fr.pack(fill=tk.BOTH, expand=True)
        self._result_text = ScrolledText(
            res_fr, height=8, state=tk.DISABLED,
            wrap=tk.WORD, font=("Consolas", 9))
        self._result_text.pack(fill=tk.BOTH, expand=True)
        enable_clipboard_for_text(self._result_text)

        ttk.Button(main, text="Закрыть",
                   command=self.destroy).pack(anchor=tk.E, pady=(8, 0))

    def _browse_orig(self):
        p = filedialog.askopenfilename(
            title="Выберите оригинальный файл",
            filetypes=[("Все файлы", "*.*"),
                       ("PDF", "*.pdf"), ("XML", "*.xml")])
        if p:
            self._orig_var.set(p)
            # Автоподстановка .sig
            for ext in (".sig", ".sgn", ".p7s", ".p7d"):
                sig_path = p + ext
                if os.path.exists(sig_path) and not self._sig_var.get():
                    self._sig_var.set(sig_path)
                    break

    def _browse_sig(self):
        p = filedialog.askopenfilename(
            title="Выберите файл подписи (.sig)",
            filetypes=[("Подпись", "*.sig *.sgn *.p7s *.p7d"),
                       ("Все файлы", "*.*")])
        if p:
            self._sig_var.set(p)

    def _verify(self):
        orig = self._orig_var.get().strip()
        sig = self._sig_var.get().strip()
        if not orig:
            messagebox.showwarning(
                "Файл", "Выберите оригинальный файл.", parent=self)
            return
        if not sig:
            messagebox.showwarning(
                "Подпись", "Выберите файл подписи (.sig).", parent=self)
            return

        self._set_result("Проверка...")
        self.update_idletasks()

        info = _crypto_signer.verify_signature_detailed(orig, sig)

        lines = []
        if info.get("valid"):
            lines.append("=== ПОДПИСЬ ДЕЙСТВИТЕЛЬНА ===\n")
        else:
            lines.append("=== ПОДПИСЬ НЕДЕЙСТВИТЕЛЬНА ===\n")
            if info.get("error"):
                lines.append("Ошибка: %s\n" % info["error"])

        if info.get("signer_subject"):
            lines.append("Подписант:    %s" % info["signer_subject"])
        if info.get("signer_issuer"):
            lines.append("Издатель:     %s" % info["signer_issuer"])
        if info.get("valid_from"):
            lines.append("Действует с:  %s" % info["valid_from"])
        if info.get("valid_to"):
            lines.append("Действует до: %s" % info["valid_to"])
        if info.get("thumbprint"):
            lines.append("Отпечаток:    %s" % info["thumbprint"])

        self._set_result("\n".join(lines))

    def _set_result(self, text):
        self._result_text.config(state=tk.NORMAL)
        self._result_text.delete("1.0", tk.END)
        self._result_text.insert(tk.END, text)
        self._result_text.config(state=tk.DISABLED)


# =============================================================================
# ДИАЛОГ МАССОВОЙ ПРОВЕРКИ ПАПКИ (v4.0 — новый)
# =============================================================================

class _BatchVerifyDialog(tk.Toplevel):
    """Рекурсивный поиск пар (файл + .sig) в папке и проверка всех подписей."""

    def __init__(self, parent):
        super().__init__(parent)
        self.title("Массовая проверка подписей в папке")
        self.transient(parent)
        self.grab_set()
        w, h = 780, 560
        x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        self.geometry("%dx%d+%d+%d" % (w, h, x, y))
        self.resizable(True, True)
        self.minsize(600, 400)
        self._results = []  # type: List[Dict]
        self._build_ui()

    def _build_ui(self):
        main = ttk.Frame(self, padding="12")
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="Массовая проверка подписей",
                  font=("Segoe UI", 11, "bold")).pack(
            anchor=tk.W, pady=(0, 8))

        dir_fr = ttk.Frame(main)
        dir_fr.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(dir_fr, text="Папка:").pack(side=tk.LEFT, padx=(0, 4))
        self._dir_var = tk.StringVar()
        ttk.Entry(dir_fr, textvariable=self._dir_var,
                  state="readonly").pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        ttk.Button(dir_fr, text="Обзор...",
                   command=self._browse_dir).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(dir_fr, text="Проверить",
                   command=self._run_verify,
                   style="Accent.TButton").pack(side=tk.LEFT)

        # Таблица результатов
        tree_fr = ttk.Frame(main)
        tree_fr.pack(fill=tk.BOTH, expand=True, pady=(0, 4))

        cols = ("status", "file", "signer", "valid_to")
        self._tree = ttk.Treeview(
            tree_fr, columns=cols, show="headings", height=12)
        self._tree.heading("status", text="Статус")
        self._tree.heading("file", text="Файл")
        self._tree.heading("signer", text="Подписант")
        self._tree.heading("valid_to", text="Действует до")
        self._tree.column("status", width=60, anchor=tk.CENTER)
        self._tree.column("file", width=300)
        self._tree.column("signer", width=250)
        self._tree.column("valid_to", width=100)

        self._tree.tag_configure("ok", foreground="#006600")
        self._tree.tag_configure("fail", foreground="#CC0000")

        vsb = ttk.Scrollbar(
            tree_fr, orient=tk.VERTICAL, command=self._tree.yview)
        self._tree.configure(yscrollcommand=vsb.set)
        self._tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # Статус и прогресс
        sf = ttk.Frame(main)
        sf.pack(fill=tk.X, pady=(0, 4))
        self._status_var = tk.StringVar(value="Выберите папку для проверки")
        ttk.Label(sf, textvariable=self._status_var,
                  font=("Segoe UI", 9)).pack(side=tk.LEFT)
        self._progress = ttk.Progressbar(
            sf, mode="determinate", length=200)
        self._progress.pack(side=tk.RIGHT)

        btn_fr = ttk.Frame(main)
        btn_fr.pack(fill=tk.X)
        ttk.Button(btn_fr, text="Закрыть",
                   command=self.destroy).pack(side=tk.RIGHT)

    def _browse_dir(self):
        d = filedialog.askdirectory(title="Выберите папку для проверки")
        if d:
            self._dir_var.set(d)

    def _run_verify(self):
        folder = self._dir_var.get().strip()
        if not folder or not os.path.isdir(folder):
            messagebox.showwarning(
                "Папка", "Выберите существующую папку.", parent=self)
            return

        # Очищаем предыдущие результаты
        for item in self._tree.get_children():
            self._tree.delete(item)
        self._results = []

        # Ищем все .sig файлы рекурсивно
        sig_files = []
        folder_path = Path(folder)
        for ext in (".sig", ".sgn", ".p7s", ".p7d"):
            sig_files.extend(folder_path.rglob("*%s" % ext))

        if not sig_files:
            self._status_var.set("Файлы подписей (.sig) не найдены")
            return

        total = len(sig_files)
        self._progress.config(maximum=total, value=0)
        self._status_var.set("Проверка 0/%d..." % total)
        self.update_idletasks()

        ok_count = 0
        fail_count = 0

        for i, sig_file in enumerate(sig_files, 1):
            self._status_var.set(
                "Проверка %d/%d: %s" % (i, total, sig_file.name))
            self._progress.config(value=i)
            self.update_idletasks()

            # Определяем оригинальный файл
            orig_name = sig_file.stem  # убираем .sig
            if sig_file.suffix.lower() in (".sig", ".sgn", ".p7s", ".p7d"):
                orig_path = sig_file.parent / orig_name
            else:
                orig_path = sig_file.parent / orig_name

            if not orig_path.exists():
                # Пробуем другой вариант: файл.pdf.sig -> файл.pdf
                orig_path = sig_file.with_suffix("")
                if not orig_path.exists():
                    result = {
                        "status": "!",
                        "file": sig_file.name,
                        "signer": "",
                        "valid_to": "",
                        "error": "Оригинал не найден"
                    }
                    self._results.append(result)
                    self._tree.insert("", tk.END, values=(
                        "!", sig_file.name, "(оригинал не найден)", ""),
                        tags=("fail",))
                    fail_count += 1
                    continue

            try:
                info = _crypto_signer.verify_signature_detailed(
                    orig_path, sig_file)
                if info.get("valid"):
                    status_icon = "+"
                    tag = "ok"
                    ok_count += 1
                else:
                    status_icon = "!"
                    tag = "fail"
                    fail_count += 1
                signer = info.get("signer_subject", "")
                valid_to = info.get("valid_to", "")
                self._tree.insert("", tk.END, values=(
                    status_icon, orig_path.name, signer, valid_to),
                    tags=(tag,))
                info["file"] = str(orig_path)
                info["sig"] = str(sig_file)
                self._results.append(info)
            except Exception as e:
                fail_count += 1
                self._tree.insert("", tk.END, values=(
                    "!", sig_file.name, str(e)[:80], ""),
                    tags=("fail",))

        self._status_var.set(
            "Готово: %d проверено, %d OK, %d ошибок"
            % (total, ok_count, fail_count))
        self._progress.config(value=total)


# =============================================================================
# ДИАЛОГ ИСТОРИИ (v4.0 — с экспортом CSV)
# =============================================================================

class _HistoryDialog(tk.Toplevel):

    def __init__(self, parent):
        super().__init__(parent)
        self.title("История подписаний")
        self.transient(parent)
        w, h = 780, 560
        x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        self.geometry("%dx%d+%d+%d" % (w, h, x, y))
        self.resizable(True, True)
        self._build_ui()

    def _build_ui(self):
        main = ttk.Frame(self, padding="12")
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="История подписаний",
                  font=("Segoe UI", 11, "bold")).pack(
            anchor=tk.W, pady=(0, 8))

        tree_fr = ttk.Frame(main)
        tree_fr.pack(fill=tk.BOTH, expand=True)

        cols = ("time", "subject", "method", "total", "ok", "err")
        self.tree = ttk.Treeview(
            tree_fr, columns=cols, show="headings", height=14)
        self.tree.heading("time", text="Дата/время")
        self.tree.heading("subject", text="Подписант")
        self.tree.heading("method", text="Метод")
        self.tree.heading("total", text="Всего")
        self.tree.heading("ok", text="Успешно")
        self.tree.heading("err", text="Ошибок")
        self.tree.column("time", width=130)
        self.tree.column("subject", width=250)
        self.tree.column("method", width=120)
        self.tree.column("total", width=60)
        self.tree.column("ok", width=60)
        self.tree.column("err", width=60)

        vsb = ttk.Scrollbar(
            tree_fr, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # Детали записи при выборе
        self._detail_text = ScrolledText(
            main, height=5, state=tk.DISABLED,
            wrap=tk.WORD, font=("Consolas", 8))
        self._detail_text.pack(fill=tk.X, pady=(6, 0))
        enable_clipboard_for_text(self._detail_text)

        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        records = _signing_history.get_records()
        self._records = records
        for i, r in enumerate(records):
            self.tree.insert("", tk.END, iid=str(i), values=(
                r.get("timestamp", ""),
                r.get("subject", ""),
                r.get("method", ""),
                r.get("total", 0),
                r.get("success", 0),
                r.get("errors", 0),
            ))

        btn_fr = ttk.Frame(main)
        btn_fr.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(btn_fr, text="Экспорт в CSV",
                   command=self._export_csv).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_fr, text="Очистить историю",
                   command=self._clear_history).pack(side=tk.LEFT)
        ttk.Button(btn_fr, text="Закрыть",
                   command=self.destroy).pack(side=tk.RIGHT)

    def _on_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx >= len(self._records):
            return
        r = self._records[idx]
        lines = []
        for f in r.get("signed_ok", []):
            lines.append("  OK: %s -> %s" % (
                Path(f["file"]).name, Path(f["sig"]).name))
        for f in r.get("signed_fail", []):
            lines.append("  ОШИБКА: %s: %s" % (
                Path(f["file"]).name, f.get("error", "")))
        self._detail_text.config(state=tk.NORMAL)
        self._detail_text.delete("1.0", tk.END)
        self._detail_text.insert(
            tk.END, "\n".join(lines) if lines else "(нет данных)")
        self._detail_text.config(state=tk.DISABLED)

    def _export_csv(self):
        """Экспорт истории подписаний в CSV-файл."""
        if not self._records:
            messagebox.showinfo(
                "Экспорт", "История пуста.", parent=self)
            return
        csv_path = filedialog.asksaveasfilename(
            title="Сохранить историю в CSV",
            defaultextension=".csv",
            filetypes=[("CSV файлы", "*.csv"), ("Все файлы", "*.*")],
            initialfile="signing_history_%s.csv" % datetime.now().strftime(
                "%Y%m%d"))
        if not csv_path:
            return
        try:
            _signing_history.export_csv(csv_path)
            messagebox.showinfo(
                "Экспорт", "История сохранена:\n%s" % csv_path,
                parent=self)
        except Exception as e:
            messagebox.showerror(
                "Ошибка", "Ошибка экспорта:\n%s" % e, parent=self)

    def _clear_history(self):
        """Очистка истории подписаний."""
        if not messagebox.askyesno(
            "Очистка",
            "Удалить всю историю подписаний?\n"
            "Это действие нельзя отменить.", parent=self):
            return
        _signing_history.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._records = []
        self._detail_text.config(state=tk.NORMAL)
        self._detail_text.delete("1.0", tk.END)
        self._detail_text.config(state=tk.DISABLED)


# =============================================================================
# ДИАЛОГ ДИАГНОСТИКИ (v4.0 — новый)
# =============================================================================

class _DiagDialog(tk.Toplevel):
    """Диагностика системы: ОС, Python, CSP, сертификаты."""

    def __init__(self, parent):
        super().__init__(parent)
        self.title("Диагностика системы")
        self.transient(parent)
        self.grab_set()
        w, h = 640, 500
        x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        self.geometry("%dx%d+%d+%d" % (w, h, x, y))
        self.resizable(True, True)
        self.minsize(500, 350)
        self._build_ui()
        self.after(100, self._run_diag)

    def _build_ui(self):
        main = ttk.Frame(self, padding="12")
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="Диагностика системы",
                  font=("Segoe UI", 11, "bold")).pack(
            anchor=tk.W, pady=(0, 8))

        self._text = ScrolledText(
            main, height=18, state=tk.DISABLED,
            wrap=tk.WORD, font=("Consolas", 9))
        self._text.pack(fill=tk.BOTH, expand=True, pady=(0, 8))
        enable_clipboard_for_text(self._text)

        btn_fr = ttk.Frame(main)
        btn_fr.pack(fill=tk.X)
        ttk.Button(btn_fr, text="Сохранить в файл",
                   command=self._save_to_file).pack(
            side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_fr, text="Копировать",
                   command=self._copy_all).pack(side=tk.LEFT)
        ttk.Button(btn_fr, text="Закрыть",
                   command=self.destroy).pack(side=tk.RIGHT)

    def _run_diag(self):
        """Собирает диагностическую информацию."""
        lines = []
        lines.append("=" * 60)
        lines.append("%s — Диагностика v%s" % (APP_NAME, APP_VERSION))
        lines.append("Дата: %s" % datetime.now().strftime(
            "%d.%m.%Y %H:%M:%S"))
        lines.append("=" * 60)
        lines.append("")

        # ОС
        lines.append("--- Операционная система ---")
        lines.append("Платформа: %s" % platform.platform())
        lines.append("Система: %s %s" % (platform.system(), platform.release()))
        lines.append("Архитектура: %s" % platform.machine())
        if sys.platform == "win32":
            lines.append("Windows: %s" % platform.version())
        lines.append("")

        # Python
        lines.append("--- Python ---")
        lines.append("Версия: %s" % sys.version)
        lines.append("Исполняемый: %s" % sys.executable)
        lines.append("Frozen: %s" % getattr(sys, 'frozen', False))
        lines.append("Рабочая папка: %s" % _BASE_DIR)
        lines.append("")

        # КриптоПро
        lines.append("--- КриптоПро CSP ---")
        lines.append("Доступен: %s" % _crypto_signer.is_available())
        lines.append("Метод: %s" % _crypto_signer.get_mode_description())
        lines.append("Версия CSP: %s" % _crypto_signer.get_csp_version())
        cryptcp = _crypto_signer.find_cryptcp()
        if cryptcp:
            lines.append("cryptcp: %s" % cryptcp)
        lines.append("")

        # Сертификаты
        lines.append("--- Сертификаты ---")
        try:
            certs = _crypto_signer.get_certificates()
            lines.append("Найдено: %d" % len(certs))
            for i, cert in enumerate(certs, 1):
                has_key = cert.get(
                    "has_private_key", "").lower() == "true"
                key_mark = "[KEY]" if has_key else "[---]"
                lines.append("  %d. %s %s" % (
                    i, key_mark, cert.get("subject", "---")))
                lines.append("     Отпечаток: %s" % cert.get(
                    "thumbprint", "---"))
                lines.append("     Действует до: %s" % cert.get(
                    "valid_to", "---"))
                lines.append("     Хранилище: %s" % cert.get(
                    "store", "---"))
        except Exception as e:
            lines.append("Ошибка получения сертификатов: %s" % e)
        lines.append("")

        # Зависимости
        lines.append("--- Дополнительно ---")
        lines.append("Drag & Drop (windnd): %s" % (
            "Да" if HAS_DND else "Нет"))
        lines.append("Лог-файл: %s" % LOG_FILE)
        lines.append("Debug-лог: %s" % DEBUG_LOG_FILE)
        lines.append("Конфиг: %s" % CONFIG_FILE)
        lines.append("История: %s" % HISTORY_FILE)
        lines.append("")
        lines.append("=" * 60)

        self._diag_text = "\n".join(lines)
        self._text.config(state=tk.NORMAL)
        self._text.delete("1.0", tk.END)
        self._text.insert(tk.END, self._diag_text)
        self._text.config(state=tk.DISABLED)

    def _save_to_file(self):
        """Сохранить диагностику в текстовый файл."""
        path = filedialog.asksaveasfilename(
            title="Сохранить диагностику",
            defaultextension=".txt",
            filetypes=[("Текстовые файлы", "*.txt"),
                       ("Все файлы", "*.*")],
            initialfile="diag_%s.txt" % datetime.now().strftime(
                "%Y%m%d_%H%M%S"))
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._diag_text)
            messagebox.showinfo(
                "Сохранено",
                "Диагностика сохранена:\n%s" % path, parent=self)
        except Exception as e:
            messagebox.showerror(
                "Ошибка", "Ошибка сохранения:\n%s" % e, parent=self)

    def _copy_all(self):
        """Копировать диагностику в буфер обмена."""
        try:
            self.clipboard_clear()
            self.clipboard_append(self._diag_text)
        except Exception:
            pass

