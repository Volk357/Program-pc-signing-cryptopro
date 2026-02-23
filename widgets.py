"""
Вспомогательные виджеты и хелперы для Tkinter.
Clipboard-биндинги, работающие в любой раскладке (включая русскую).
"""

import tkinter as tk

# Keycodes для Ctrl+A/C/V/X (физические коды, не зависят от раскладки)
_KC_A, _KC_C, _KC_V, _KC_X = 65, 67, 86, 88


def enable_clipboard_for_entry(entry_widget):
    """Принудительно включает Ctrl+C/V/X/A для Entry-виджетов."""

    def _on_key(event):
        if not (event.state & 0x4):
            return
        kc = event.keycode
        if kc == _KC_V:
            try:
                if entry_widget.selection_present():
                    entry_widget.delete(tk.SEL_FIRST, tk.SEL_LAST)
                text = entry_widget.clipboard_get()
                text = text.replace('\r\n', ' ').replace('\n', ' ').replace('\r', ' ')
                entry_widget.insert(tk.INSERT, text)
            except (tk.TclError, Exception):
                pass
            return "break"
        elif kc == _KC_C:
            try:
                if entry_widget.selection_present():
                    text = entry_widget.selection_get()
                    entry_widget.clipboard_clear()
                    entry_widget.clipboard_append(text)
            except (tk.TclError, Exception):
                pass
            return "break"
        elif kc == _KC_X:
            try:
                if entry_widget.selection_present():
                    text = entry_widget.selection_get()
                    entry_widget.clipboard_clear()
                    entry_widget.clipboard_append(text)
                    entry_widget.delete(tk.SEL_FIRST, tk.SEL_LAST)
            except (tk.TclError, Exception):
                pass
            return "break"
        elif kc == _KC_A:
            entry_widget.select_range(0, tk.END)
            entry_widget.icursor(tk.END)
            return "break"

    entry_widget.bind("<Key>", _on_key, add=True)


def enable_clipboard_for_text(text_widget):
    """Принудительно включает Ctrl+C/V/X/A для Text/ScrolledText."""

    def _on_key(event):
        if not (event.state & 0x4):
            return
        kc = event.keycode
        if kc == _KC_V:
            try:
                try:
                    text_widget.delete(tk.SEL_FIRST, tk.SEL_LAST)
                except tk.TclError:
                    pass
                text = text_widget.clipboard_get()
                text_widget.insert(tk.INSERT, text)
            except (tk.TclError, Exception):
                pass
            return "break"
        elif kc == _KC_C:
            try:
                text = text_widget.get(tk.SEL_FIRST, tk.SEL_LAST)
                text_widget.clipboard_clear()
                text_widget.clipboard_append(text)
            except (tk.TclError, Exception):
                pass
            return "break"
        elif kc == _KC_X:
            try:
                text = text_widget.get(tk.SEL_FIRST, tk.SEL_LAST)
                text_widget.clipboard_clear()
                text_widget.clipboard_append(text)
                text_widget.delete(tk.SEL_FIRST, tk.SEL_LAST)
            except (tk.TclError, Exception):
                pass
            return "break"
        elif kc == _KC_A:
            text_widget.tag_add(tk.SEL, "1.0", tk.END)
            return "break"

    text_widget.bind("<Key>", _on_key, add=True)
