"""
Конфигурация, константы и утилиты приложения.
"""

import json
import logging
import os
import sys
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path

# =============================================================================
# ВЕРСИЯ И ПУТИ
# =============================================================================

APP_VERSION = "4.1"
APP_NAME = "Подписание"

# Настраиваемые (через config.json или переменные окружения)
ORG_NAME = os.environ.get("SIGN_APP_ORG", "")
SUPPORT_CONTACTS = os.environ.get("SIGN_APP_SUPPORT", "")

_BASE_DIR = Path(os.path.dirname(os.path.abspath(
    sys.executable if getattr(sys, 'frozen', False) else __file__
)))

LOG_DIR = _BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "app.log"
DEBUG_LOG_FILE = LOG_DIR / "debug.log"
CONFIG_FILE = _BASE_DIR / "config.json"
HISTORY_FILE = _BASE_DIR / "signing_history.json"

CERT_EXPIRY_WARN_DAYS = 30
SIGN_FILE_MASKS = ("*.pdf", "*.xml")


# =============================================================================
# ЛОГИРОВАНИЕ
# =============================================================================

def setup_logging():
    """Настройка двухуровневого логирования: app.log + debug.log."""
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    app_logger = logging.getLogger("SignApp")
    app_logger.setLevel(logging.DEBUG)
    if not app_logger.handlers:
        try:
            fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
            fh.setLevel(logging.INFO)
            fh.setFormatter(logging.Formatter(
                "%(asctime)s - %(levelname)s - %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"))
            app_logger.addHandler(fh)
        except Exception:
            pass
        try:
            dh = logging.FileHandler(DEBUG_LOG_FILE, encoding="utf-8")
            dh.setLevel(logging.DEBUG)
            dh.setFormatter(logging.Formatter(
                "%(asctime)s - %(levelname)s - %(funcName)s - %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"))
            app_logger.addHandler(dh)
        except Exception:
            pass
    return app_logger


logger = setup_logging()


# =============================================================================
# КОНФИГУРАЦИЯ
# =============================================================================

@dataclass
class AppConfig:
    last_dir: str = ""
    cryptopro_custom_path: str = ""
    last_thumbprint: str = ""
    last_subject: str = ""
    filter_private_key_only: bool = True
    filter_valid_only: bool = True
    org_name: str = ""
    support_contacts: str = ""


def load_config():
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return AppConfig(**{k: v for k, v in data.items()
                                    if k in AppConfig.__dataclass_fields__})
        except Exception as e:
            logger.warning("Ошибка загрузки config: %s", e)
    return AppConfig()


def save_config(config):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(asdict(config), f, ensure_ascii=False, indent=2)
    except Exception as e:
        logger.warning("Ошибка сохранения config: %s", e)


def get_org_name():
    """Возвращает название организации из config или env."""
    cfg = load_config()
    return cfg.org_name or ORG_NAME or ""


def get_support_contacts():
    """Возвращает контакты техподдержки из config или env."""
    cfg = load_config()
    return cfg.support_contacts or SUPPORT_CONTACTS or ""


# =============================================================================
# УТИЛИТЫ
# =============================================================================

def parse_cert_date(date_str):
    """Парсит дату сертификата в datetime."""
    for fmt in ("%d.%m.%Y %H:%M:%S", "%d.%m.%Y", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y"):
        try:
            return datetime.strptime(date_str.strip(), fmt)
        except (ValueError, AttributeError):
            continue
    return None


def check_cert_expiry(valid_to_str):
    """Возвращает (days_left, warning_text) или (None, None)."""
    dt = parse_cert_date(valid_to_str)
    if dt is None:
        return None, None
    days = (dt - datetime.now()).days
    if days < 0:
        return days, "ИСТЁК %d дн. назад" % abs(days)
    elif days <= CERT_EXPIRY_WARN_DAYS:
        return days, "Истекает через %d дн.!" % days
    return days, None


def format_file_size(size_bytes):
    """Форматирует размер файла."""
    if size_bytes < 1024:
        return "%d Б" % size_bytes
    elif size_bytes < 1024 * 1024:
        return "%.1f КБ" % (size_bytes / 1024.0)
    elif size_bytes < 1024 * 1024 * 1024:
        return "%.1f МБ" % (size_bytes / (1024.0 * 1024.0))
    else:
        return "%.2f ГБ" % (size_bytes / (1024.0 * 1024.0 * 1024.0))
