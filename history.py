"""
Журнал подписаний — хранение, экспорт в CSV, очистка.
"""

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from config import logger, HISTORY_FILE

class SigningHistory:
    """Журнал подписаний — кто, когда, какие файлы, каким методом."""

    MAX_RECORDS = 500

    def __init__(self, path=None):
        self._path = Path(path) if path else HISTORY_FILE
        self._records = []  # type: List[Dict]
        self._load()

    def _load(self):
        if self._path.exists():
            try:
                with open(self._path, "r", encoding="utf-8") as f:
                    self._records = json.load(f)
            except Exception:
                self._records = []

    def _save(self):
        try:
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump(self._records, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning("Ошибка сохранения истории: %s", e)

    def add_record(self, subject, thumbprint, files_signed, files_failed,
                   method_used=""):
        record = {
            "timestamp": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
            "subject": subject,
            "thumbprint": thumbprint,
            "method": method_used,
            "signed_ok": [
                {"file": str(fp), "sig": str(sig)}
                for fp, sig in files_signed
            ],
            "signed_fail": [
                {"file": str(fp), "error": err}
                for fp, err in files_failed
            ],
            "total": len(files_signed) + len(files_failed),
            "success": len(files_signed),
            "errors": len(files_failed),
        }
        self._records.append(record)
        if len(self._records) > self.MAX_RECORDS:
            self._records = self._records[-self.MAX_RECORDS:]
        self._save()

    def get_records(self):
        return list(reversed(self._records))

    def clear(self):
        self._records = []
        self._save()

    def export_csv(self, csv_path):
        """Экспорт истории подписаний в CSV-файл."""
        records = self.get_records()
        with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, delimiter=";")
            writer.writerow([
                "Дата/время", "Подписант", "Отпечаток", "Метод",
                "Всего", "Успешно", "Ошибок", "Файлы (ОК)", "Файлы (ошибки)"
            ])
            for r in records:
                ok_files = ", ".join(
                    Path(x["file"]).name for x in r.get("signed_ok", []))
                fail_files = ", ".join(
                    "%s: %s" % (Path(x["file"]).name, x.get("error", ""))
                    for x in r.get("signed_fail", []))
                writer.writerow([
                    r.get("timestamp", ""),
                    r.get("subject", ""),
                    r.get("thumbprint", ""),
                    r.get("method", ""),
                    r.get("total", 0),
                    r.get("success", 0),
                    r.get("errors", 0),
                    ok_files,
                    fail_files,
                ])
        return csv_path
