#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Подписание документов УКЭП — КриптоПро CSP 4.0 / 5.0
Главное окно приложения и точка входа.
"""

import os
import subprocess
import sys
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Dict, List, Optional

from config import (
    APP_NAME, APP_VERSION, SIGN_FILE_MASKS,
    logger, load_config, save_config, format_file_size,
    get_org_name, get_support_contacts,
)
from crypto import CryptoProSigner
from history import SigningHistory
from widgets import enable_clipboard_for_text
from dialogs import (
    set_globals, HAS_DND,
    _CertificateSelectDialog, _VerifyDialog,
    _BatchVerifyDialog, _HistoryDialog, _DiagDialog,
)

# Опциональный Drag & Drop
try:
    import windnd  # type: ignore
except ImportError:
    windnd = None

# Глобальные экземпляры
crypto_signer = CryptoProSigner()
signing_history = SigningHistory()

_startup_config = load_config()
if _startup_config.cryptopro_custom_path:
    crypto_signer.set_custom_path(_startup_config.cryptopro_custom_path)

# Передаём в dialogs
set_globals(crypto_signer, signing_history)


# =============================================================================
# ГЛАВНОЕ ОКНО
# =============================================================================

class SignApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("%s v%s" % (APP_NAME, APP_VERSION))
        self.geometry("920x750")
        self.minsize(700, 560)
        self.resizable(True, True)

        self.config_data = load_config()
        self._files_to_sign = []  # type: List[Path]
        self._file_statuses = {}  # type: Dict[str, str]
        self._last_cert_info = None  # type: Optional[Dict]
        self._sort_reverse = {}  # type: Dict[str, bool]

        self._setup_styles()
        self._create_widgets()
        self._create_context_menu()
        self._bind_hotkeys()

        # Drag & drop
        if HAS_DND and windnd is not None:
            try:
                windnd.hook_dropfiles(self, func=self._on_drop_files)
            except Exception:
                pass

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.append_log("Приложение запущено (v%s)" % APP_VERSION)
        if HAS_DND:
            self.append_log("Drag & Drop: включён (windnd)")
        else:
            self.append_log(
                "Drag & Drop: не доступен (pip install windnd)")
        self.after(200, self._check_crypto_on_start)

    def _setup_styles(self):
        st = ttk.Style()
        for t in ["clam", "vista", "winnative", "aqua"]:
            if t in st.theme_names():
                try:
                    st.theme_use(t)
                    break
                except Exception:
                    continue
        st.configure(".", font=("Segoe UI", 10))
        st.configure("TButton", padding=(8, 4))
        st.configure("Accent.TButton", padding=(12, 6),
                      font=("Segoe UI", 10, "bold"),
                      foreground="#1a5276")
        st.configure("Sign.TButton", padding=(14, 8),
                      font=("Segoe UI", 11, "bold"),
                      foreground="#1e8449")
        st.configure("TLabelframe.Label",
                      font=("Segoe UI", 9, "bold"),
                      foreground="#1a5276")

    # ==================================================================
    # СОЗДАНИЕ ВИДЖЕТОВ
    # ==================================================================

    def _create_widgets(self):
        mf = ttk.Frame(self, padding="6")
        mf.pack(fill=tk.BOTH, expand=True)

        # --- Header ---
        hdr = tk.Frame(mf, bg="#143D5C", padx=12, pady=8)
        hdr.pack(fill=tk.X, pady=(0, 6))
        hl = tk.Frame(hdr, bg="#143D5C")
        hl.pack(side=tk.LEFT)
        tk.Label(hl, text="%s документов УКЭП" % APP_NAME,
                 font=("Segoe UI", 14, "bold"), fg="white",
                 bg="#143D5C").pack(side=tk.LEFT)
        tk.Label(hl, text="v%s" % APP_VERSION,
                 font=("Segoe UI", 9), fg="#7FB3D8",
                 bg="#143D5C").pack(
            side=tk.LEFT, padx=(8, 0), pady=(4, 0))
        org = get_org_name()
        if org:
            tk.Label(hdr, text=org,
                     font=("Segoe UI", 8), fg="#7FB3D8", bg="#143D5C",
                     justify=tk.RIGHT).pack(side=tk.RIGHT)

        # --- Панель файлов (Treeview) ---
        file_fr = ttk.LabelFrame(
            mf, text="Файлы для подписания", padding="6")
        file_fr.pack(fill=tk.BOTH, expand=True, pady=(0, 4))

        dnd_hint = " (или перетащите в окно)" if HAS_DND else ""
        ttk.Label(file_fr,
                  text=("Добавьте файлы PDF / XML для подписания%s  "
                        "|  Ctrl+O — добавить, Delete — удалить, "
                        "F5 — обновить" % dnd_hint),
                  font=("Segoe UI", 8), foreground="#666").pack(
            anchor=tk.W, pady=(0, 4))

        tree_fr = ttk.Frame(file_fr)
        tree_fr.pack(fill=tk.BOTH, expand=True)

        cols = ("status", "name", "type", "size", "folder")
        self.file_tree = ttk.Treeview(
            tree_fr, columns=cols, show="headings", height=8,
            selectmode="extended")
        self.file_tree.heading(
            "status", text="Ст.",
            command=lambda: self._sort_column("status"))
        self.file_tree.heading(
            "name", text="Имя файла",
            command=lambda: self._sort_column("name"))
        self.file_tree.heading(
            "type", text="Тип",
            command=lambda: self._sort_column("type"))
        self.file_tree.heading(
            "size", text="Размер",
            command=lambda: self._sort_column("size"))
        self.file_tree.heading(
            "folder", text="Папка",
            command=lambda: self._sort_column("folder"))
        self.file_tree.column("status", width=40, anchor=tk.CENTER)
        self.file_tree.column("name", width=280)
        self.file_tree.column("type", width=60, anchor=tk.CENTER)
        self.file_tree.column("size", width=80, anchor=tk.E)
        self.file_tree.column("folder", width=300)

        self.file_tree.tag_configure("signed", foreground="#006600")
        self.file_tree.tag_configure("error", foreground="#CC0000")
        self.file_tree.tag_configure("pending", foreground="#333333")

        vsb = ttk.Scrollbar(
            tree_fr, orient=tk.VERTICAL,
            command=self.file_tree.yview)
        hsb = ttk.Scrollbar(
            tree_fr, orient=tk.HORIZONTAL,
            command=self.file_tree.xview)
        self.file_tree.configure(
            yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.file_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        fb = ttk.Frame(file_fr)
        fb.pack(fill=tk.X, pady=(4, 0))
        ttk.Button(fb, text="+ Добавить файлы",
                   command=self._add_files).pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(fb, text="+ Добавить папку",
                   command=self._add_folder).pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(fb, text="- Удалить выбранные",
                   command=self._remove_selected).pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(fb, text="Очистить",
                   command=self._clear_files).pack(side=tk.LEFT)

        self._file_count_var = tk.StringVar(value="Файлов: 0")
        ttk.Label(fb, textvariable=self._file_count_var,
                  font=("Segoe UI", 9, "bold")).pack(side=tk.RIGHT)

        # --- Кнопки действий ---
        act_fr = ttk.Frame(mf)
        act_fr.pack(fill=tk.X, pady=(2, 4))

        ttk.Button(act_fr, text="  Подписать  ",
                   command=self._on_sign,
                   style="Sign.TButton").pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(
            act_fr,
            text="  Подписать ещё (тот же серт.)  ",
            command=self._on_sign_again,
            style="Accent.TButton").pack(side=tk.LEFT, padx=(0, 8))

        ttk.Separator(act_fr, orient=tk.VERTICAL).pack(
            side=tk.LEFT, fill=tk.Y, padx=6)

        ttk.Button(act_fr, text="Проверить подпись",
                   command=self._on_verify).pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(act_fr, text="Проверить папку",
                   command=self._on_batch_verify).pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(act_fr, text="История",
                   command=self._on_history).pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(act_fr, text="Диагностика",
                   command=self._on_diagnostics).pack(
            side=tk.LEFT, padx=(0, 4))
        ttk.Button(act_fr, text="О программе",
                   command=self._on_about).pack(side=tk.RIGHT)

        # --- КриптоПро ---
        crypto_fr = ttk.LabelFrame(
            mf, text="КриптоПро CSP", padding="4")
        crypto_fr.pack(fill=tk.X, pady=(0, 4))

        self.crypto_status_var = tk.StringVar(value="Определение...")
        ttk.Label(crypto_fr, textvariable=self.crypto_status_var,
                  font=("Segoe UI", 9)).pack(
            anchor=tk.W, side=tk.LEFT)
        ttk.Button(crypto_fr, text="Обновить",
                   command=self._refresh_crypto).pack(
            side=tk.RIGHT, padx=(4, 0))
        ttk.Button(crypto_fr, text="Указать путь к cryptcp",
                   command=self._on_set_cryptcp_path).pack(side=tk.RIGHT)

        # --- Лог ---
        log_fr = ttk.LabelFrame(mf, text="Журнал", padding="4")
        log_fr.pack(fill=tk.BOTH, expand=True, pady=(0, 4))
        self.log_text = ScrolledText(
            log_fr, height=6, state=tk.DISABLED,
            wrap=tk.WORD, font=("Consolas", 9))
        self.log_text.pack(fill=tk.BOTH, expand=True)
        enable_clipboard_for_text(self.log_text)

        # --- Statusbar + Progressbar ---
        sf = tk.Frame(mf, bg="#F5F6F8", padx=6, pady=3)
        sf.pack(fill=tk.X, pady=(2, 0))
        self.status_var = tk.StringVar(value="Готов")
        tk.Label(sf, textvariable=self.status_var,
                 font=("Segoe UI", 9),
                 bg="#F5F6F8", fg="#333", anchor=tk.W).pack(
            side=tk.LEFT, fill=tk.X, expand=True)
        self.progressbar = ttk.Progressbar(
            sf, mode="determinate", length=200, maximum=100)
        self.progressbar.pack(side=tk.RIGHT, padx=(10, 0))

        # --- Footer ---
        footer_parts = []
        org = get_org_name()
        contacts = get_support_contacts()
        if org:
            footer_parts.append(org)
        if contacts:
            footer_parts.append("техподдержка: %s" % contacts)
        if footer_parts:
            ft = tk.Frame(mf, bg="#E8ECF0", padx=8, pady=4)
            ft.pack(fill=tk.X, pady=(2, 0))
            tk.Label(ft, text="  |  ".join(footer_parts),
                     font=("Segoe UI", 8), foreground="#555",
                     bg="#E8ECF0",
                     justify=tk.CENTER).pack(anchor=tk.CENTER)

    # ==================================================================
    # КОНТЕКСТНОЕ МЕНЮ
    # ==================================================================

    def _create_context_menu(self):
        self._ctx_menu = tk.Menu(self, tearoff=0)
        self._ctx_menu.add_command(
            label="Открыть файл", command=self._ctx_open_file)
        self._ctx_menu.add_command(
            label="Открыть папку", command=self._ctx_open_folder)
        self._ctx_menu.add_separator()
        self._ctx_menu.add_command(
            label="Удалить из списка",
            command=self._remove_selected)
        self._ctx_menu.add_command(
            label="Очистить список", command=self._clear_files)
        self.file_tree.bind("<Button-3>", self._show_context_menu)

    def _show_context_menu(self, event):
        iid = self.file_tree.identify_row(event.y)
        if iid:
            self.file_tree.selection_set(iid)
        try:
            self._ctx_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._ctx_menu.grab_release()

    def _ctx_open_file(self):
        sel = self.file_tree.selection()
        if not sel:
            return
        idx = self.file_tree.index(sel[0])
        if idx < len(self._files_to_sign):
            fp = self._files_to_sign[idx]
            if fp.exists():
                try:
                    os.startfile(str(fp))
                except Exception as e:
                    logger.warning("Не удалось открыть файл: %s", e)

    def _ctx_open_folder(self):
        sel = self.file_tree.selection()
        if not sel:
            return
        idx = self.file_tree.index(sel[0])
        if idx < len(self._files_to_sign):
            self._open_folder(self._files_to_sign[idx].parent)

    # ==================================================================
    # ГОРЯЧИЕ КЛАВИШИ
    # ==================================================================

    def _bind_hotkeys(self):
        self.bind_all("<Control-o>", lambda e: self._add_files())
        self.bind_all("<Control-O>", lambda e: self._add_files())
        self.bind_all(
            "<Control-Return>", lambda e: self._on_sign())
        self.file_tree.bind(
            "<Delete>", lambda e: self._remove_selected())
        self.bind_all("<F5>", lambda e: self._refresh_crypto())

    # ==================================================================
    # СОРТИРОВКА СТОЛБЦОВ
    # ==================================================================

    def _sort_column(self, col):
        reverse = self._sort_reverse.get(col, False)
        items = []
        for iid in self.file_tree.get_children(""):
            val = self.file_tree.set(iid, col)
            items.append((val, iid))

        if col == "size":
            def _size_key(item):
                s = item[0].strip()
                try:
                    if "ГБ" in s:
                        return float(s.replace("ГБ", "").strip()) * 1073741824
                    elif "МБ" in s:
                        return float(s.replace("МБ", "").strip()) * 1048576
                    elif "КБ" in s:
                        return float(s.replace("КБ", "").strip()) * 1024
                    elif "Б" in s:
                        return float(s.replace("Б", "").strip())
                except (ValueError, AttributeError):
                    pass
                return 0
            items.sort(key=_size_key, reverse=reverse)
        else:
            items.sort(key=lambda x: x[0].lower(), reverse=reverse)

        for i, (_, iid) in enumerate(items):
            self.file_tree.move(iid, "", i)
        self._sort_reverse[col] = not reverse

    # ==================================================================
    # УПРАВЛЕНИЕ СПИСКОМ ФАЙЛОВ
    # ==================================================================

    def _add_files(self):
        initial = (self.config_data.last_dir
                   if self.config_data.last_dir else str(Path.home()))
        paths = filedialog.askopenfilenames(
            title="Выберите файлы для подписания",
            filetypes=[("PDF и XML", "*.pdf *.xml"), ("PDF", "*.pdf"),
                       ("XML", "*.xml"), ("Все файлы", "*.*")],
            initialdir=initial)
        if paths:
            self._add_paths([Path(p) for p in paths])

    def _add_folder(self):
        initial = (self.config_data.last_dir
                   if self.config_data.last_dir else str(Path.home()))
        folder = filedialog.askdirectory(
            title="Выберите папку для подписания",
            initialdir=initial)
        if not folder:
            return
        folder_path = Path(folder)
        paths = []
        for mask in SIGN_FILE_MASKS:
            paths.extend(folder_path.rglob(mask))
        if not paths:
            messagebox.showinfo(
                "Нет файлов",
                "В папке %s не найдены файлы\n"
                "по маскам: %s" % (
                    folder, ", ".join(SIGN_FILE_MASKS)))
            return
        self.append_log(
            "Папка %s: найдено %d файлов" % (folder, len(paths)))
        self._add_paths(paths)

    def _add_paths(self, paths):
        added = 0
        existing = set(str(f) for f in self._files_to_sign)
        for p in paths:
            p = Path(p)
            if not p.exists():
                continue
            if p.suffix.lower() in (".sig", ".sgn", ".p7s", ".p7d"):
                self.append_log("Пропущен файл подписи: %s" % p.name)
                continue
            if str(p) not in existing:
                self._files_to_sign.append(p)
                existing.add(str(p))
                added += 1
        if added:
            self.config_data.last_dir = str(paths[0].parent)
            save_config(self.config_data)
            self._refresh_file_tree()
            self.append_log("Добавлено файлов: %d" % added)

    def _on_drop_files(self, file_list):
        paths = []
        for f in file_list:
            if isinstance(f, bytes):
                f = f.decode('utf-8', errors='replace')
            p = Path(f)
            if p.is_dir():
                for mask in SIGN_FILE_MASKS:
                    paths.extend(p.rglob(mask))
            else:
                paths.append(p)
        self._add_paths(paths)

    def _remove_selected(self):
        sel = self.file_tree.selection()
        if not sel:
            return
        indices = sorted(
            [self.file_tree.index(iid) for iid in sel], reverse=True)
        for idx in indices:
            if idx < len(self._files_to_sign):
                fp = self._files_to_sign.pop(idx)
                key = str(fp)
                if key in self._file_statuses:
                    del self._file_statuses[key]
        self._refresh_file_tree()

    def _clear_files(self):
        self._files_to_sign = []
        self._file_statuses = {}
        self._refresh_file_tree()

    def _refresh_file_tree(self):
        for item in self.file_tree.get_children():
            self.file_tree.delete(item)
        for fp in self._files_to_sign:
            status = self._file_statuses.get(str(fp), "")
            name = fp.name
            ext = fp.suffix.upper().lstrip(".")
            try:
                size = format_file_size(fp.stat().st_size)
            except OSError:
                size = "?"
            folder = str(fp.parent)

            if status == "+":
                tag = "signed"
            elif status == "!":
                tag = "error"
            else:
                tag = "pending"

            self.file_tree.insert("", tk.END, values=(
                status, name, ext, size, folder), tags=(tag,))
        self._file_count_var.set(
            "Файлов: %d" % len(self._files_to_sign))

    # ==================================================================
    # КРИПТОПРО
    # ==================================================================

    def _check_crypto_on_start(self):
        self._refresh_crypto()

    def _refresh_crypto(self):
        crypto_signer.reset_cache()
        if self.config_data.cryptopro_custom_path:
            crypto_signer.set_custom_path(
                self.config_data.cryptopro_custom_path)
        if crypto_signer.is_available():
            desc = crypto_signer.get_mode_description()
            self.crypto_status_var.set("OK: %s" % desc)
            self.append_log("КриптоПро: %s" % desc)
        else:
            self.crypto_status_var.set(
                "Не найден. Укажите путь или установите компоненты.")
            self.append_log("КриптоПро: не найден")

    def _on_set_cryptcp_path(self):
        d = filedialog.askdirectory(
            title="Выберите папку с cryptcp.exe")
        if not d:
            return
        if crypto_signer.set_custom_path(d):
            self.config_data.cryptopro_custom_path = d
            save_config(self.config_data)
            self.append_log(
                "cryptcp: %s" % crypto_signer.find_cryptcp())
        self._refresh_crypto()

    # ==================================================================
    # ПОДПИСАНИЕ
    # ==================================================================

    def _ensure_crypto(self):
        if crypto_signer.is_available():
            return True
        ans = messagebox.askyesno(
            "КриптоПро",
            "Компоненты подписания не найдены.\n\n"
            "Нужен один из:\n"
            "1. КриптоПро ЭЦП runtime (cadescom)\n"
            "2. cryptcp (КриптоПро ЭЦП SDK)\n\n"
            "Указать путь к cryptcp вручную?")
        if ans:
            self._on_set_cryptcp_path()
        return crypto_signer.is_available()

    def _on_sign(self):
        if not self._files_to_sign:
            messagebox.showinfo(
                "Нет файлов", "Добавьте файлы для подписания.")
            return
        if not self._ensure_crypto():
            return

        cert_info = self._select_certificate()
        if cert_info is None:
            return

        self._last_cert_info = cert_info
        self.config_data.last_thumbprint = cert_info.get(
            "thumbprint", "")
        self.config_data.last_subject = cert_info.get("subject", "")
        save_config(self.config_data)
        self._do_sign(cert_info)

    def _on_sign_again(self):
        if not self._files_to_sign:
            messagebox.showinfo(
                "Нет файлов", "Добавьте файлы для подписания.")
            return
        if not self._last_cert_info:
            messagebox.showinfo(
                "Нет сертификата",
                "Сначала выполните обычное подписание\n"
                "для выбора сертификата.")
            return
        if not self._ensure_crypto():
            return
        subject = self._last_cert_info.get("subject", "---")
        if not messagebox.askyesno(
            "Подтверждение",
            "Подписать %d файлов сертификатом:\n%s\n\n"
            "Продолжить?" % (
                len(self._files_to_sign), subject)):
            return
        self._do_sign(self._last_cert_info)

    def _do_sign(self, cert_info):
        thumbprint = cert_info["thumbprint"]
        pin = cert_info.get("pin")
        subject = cert_info.get("subject", "---")
        files = list(self._files_to_sign)
        total = len(files)

        self.progressbar.config(maximum=total, value=0)
        self.update_status("Подписание файлов...")
        self.append_log("--- Подписание: %d файлов ---" % total)
        self.append_log("Сертификат: %s" % subject)

        signed_ok = []
        signed_fail = []
        method_used = crypto_signer.get_mode_description()

        try:
            for i, fp in enumerate(files, 1):
                self.update_status(
                    "Подписание %d/%d: %s..." % (i, total, fp.name))
                self.progressbar.config(value=i)
                self.update_idletasks()

                try:
                    sig = crypto_signer.sign_file_detached(
                        fp, thumbprint, pin)
                    if sig.exists() and sig.stat().st_size > 0:
                        signed_ok.append((fp, sig))
                        self._file_statuses[str(fp)] = "+"
                        self.append_log(
                            "  OK: %s -> %s" % (fp.name, sig.name))
                    else:
                        signed_fail.append(
                            (fp, "Файл подписи пустой"))
                        self._file_statuses[str(fp)] = "!"
                        self.append_log(
                            "  ОШИБКА: %s — файл подписи пустой"
                            % fp.name)
                except Exception as e:
                    signed_fail.append((fp, str(e)))
                    self._file_statuses[str(fp)] = "!"
                    self.append_log(
                        "  ОШИБКА: %s: %s" % (fp.name, e))

            self._refresh_file_tree()

            # Проверка подписей
            self.update_status("Проверка подписей...")
            verify_warn = []
            for orig, sig in signed_ok:
                if not crypto_signer.verify_signature(orig, sig):
                    verify_warn.append(sig.name)
                    self.append_log(
                        "  Проверка не пройдена: %s" % sig.name)

            # Сохраняем историю
            signing_history.add_record(
                subject=subject, thumbprint=thumbprint,
                files_signed=signed_ok, files_failed=signed_fail,
                method_used=method_used)

            # Результат
            self.update_status(
                "Готово: %d/%d подписано" % (
                    len(signed_ok), total))
            self.progressbar.config(value=total)

            msg = "Подписано: %d из %d\n" % (len(signed_ok), total)
            if signed_ok:
                msg += "\nУспешно:\n" + "\n".join(
                    "  %s" % s.name for _, s in signed_ok)
            if signed_fail:
                msg += "\n\nОшибки:\n" + "\n".join(
                    "  %s: %s" % (f.name, e)
                    for f, e in signed_fail)
            if verify_warn:
                msg += ("\n\nНе прошли проверку: %s"
                        % ", ".join(verify_warn))
            msg += "\n\nФайлы .sig созданы рядом с оригиналами."

            if signed_fail:
                messagebox.showwarning("Есть ошибки", msg)
            else:
                ans = messagebox.askyesno(
                    "Подписание завершено",
                    msg + "\n\nОткрыть папку?")
                if ans:
                    self._open_folder(files[0].parent)

        except Exception as e:
            messagebox.showerror(
                "Ошибка", "Непредвиденная ошибка:\n%s" % e)
            logger.exception("Ошибка подписания")
        finally:
            self.progressbar.config(value=0)

    def _select_certificate(self):
        dialog = _CertificateSelectDialog(
            self, config=self.config_data)
        self.wait_window(dialog)
        if dialog.result:
            self.config_data.filter_private_key_only = \
                dialog._filter_key_var.get()
            self.config_data.filter_valid_only = \
                dialog._filter_valid_var.get()
            save_config(self.config_data)
        return dialog.result

    # ==================================================================
    # ПРОВЕРКА / ИСТОРИЯ / ДИАГНОСТИКА / О ПРОГРАММЕ
    # ==================================================================

    def _on_verify(self):
        _VerifyDialog(self)

    def _on_batch_verify(self):
        _BatchVerifyDialog(self)

    def _on_history(self):
        _HistoryDialog(self)

    def _on_diagnostics(self):
        _DiagDialog(self)

    def _on_about(self):
        cs = (crypto_signer.get_mode_description()
              if crypto_signer.is_available() else "Не найден")
        dnd = "Да (windnd)" if HAS_DND else "Нет (pip install windnd)"

        about_text = (
            "%s документов УКЭП\n"
            "Версия %s\n\n"
            "КриптоПро: %s\n"
            "Drag & Drop: %s\n\n"
            "Методы подписания:\n"
            "  1. CAdESCOM (КриптоПро ЭЦП runtime)\n"
            "  2. cryptcp (КриптоПро ЭЦП SDK)\n"
            "  3. .NET CMS (PowerShell)\n\n"
            "Горячие клавиши:\n"
            "  Ctrl+O — добавить файлы\n"
            "  Ctrl+Enter — подписать\n"
            "  Delete — удалить выбранные\n"
            "  F5 — обновить КриптоПро\n\n"
            "Совместимость: CSP 4.0/5.0, Windows 7-11"
            % (APP_NAME, APP_VERSION, cs, dnd))

        org = get_org_name()
        contacts = get_support_contacts()
        if org:
            about_text += "\n\n%s" % org
        if contacts:
            about_text += "\nТехподдержка: %s" % contacts

        messagebox.showinfo(
            "О программе v%s" % APP_VERSION, about_text)

    # ==================================================================
    # HELPERS
    # ==================================================================

    def append_log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(
            tk.END, "[%s] %s\n" % (ts, msg))
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)
        logger.info(msg)

    def update_status(self, msg):
        self.status_var.set(msg)
        self.update_idletasks()

    @staticmethod
    def _open_folder(path):
        folder = path if path.is_dir() else path.parent
        try:
            if sys.platform == "win32":
                os.startfile(str(folder))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(folder)])
            else:
                subprocess.Popen(["xdg-open", str(folder)])
        except Exception:
            pass

    def _on_close(self):
        self.destroy()


# =============================================================================
# ТОЧКА ВХОДА
# =============================================================================

def main():
    logger.info("Запуск v%s (GUI)", APP_VERSION)
    app = SignApp()
    app.mainloop()
    logger.info("Завершено")


if __name__ == "__main__":
    main()
