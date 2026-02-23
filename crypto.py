"""
КриптоПро CSP — обёртка для создания и проверки электронных подписей.

Совместима с КриптоПро CSP 4.0 R4+ и CSP 5.0.
Поддерживает три метода подписания (выбирается автоматически):
  1. CAdESCOM — COM-интерфейс через PowerShell (рекомендуется)
  2. cryptcp — утилита командной строки
  3. .NET CMS через PowerShell — запасной вариант
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

from config import logger

class CryptoProSigner:
    """
    Обёртка над КриптоПро CSP для создания открепленных подписей (CAdES).
    Совместима с КриптоПро CSP 4.0 R4+ и CSP 5.0.

    Поддерживает ТРИ метода (выбирается автоматически):
      1. CAdESCOM — COM-интерфейс через PowerShell (рекомендуется).
         Требует: КриптоПро CSP + бесплатный «КриптоПро ЭЦП runtime»
         (cadescom-x64.msi / cadescom-win32.msi) с cryptopro.ru/downloads.
      2. cryptcp — утилита командной строки (старый метод).
         Требует: КриптоПро ЭЦП SDK.
      3. .NET CMS через PowerShell — запасной вариант.
         Работает с базовой установкой КриптоПро CSP, но может не
         поддерживать все сценарии ГОСТ-подписи.
    """

    _SEARCH_PATHS_WIN = [
        r"C:\Program Files\Crypto Pro\CSP",
        r"C:\Program Files (x86)\Crypto Pro\CSP",
        r"C:\Program Files\CRYPTO-PRO\CSP",
        r"C:\Program Files (x86)\CRYPTO-PRO\CSP",
        r"C:\Program Files\CryptoPro\CSP",
        r"C:\Program Files (x86)\CryptoPro\CSP",
        r"C:\Program Files\Crypto-Pro\CSP",
        r"C:\Program Files (x86)\Crypto-Pro\CSP",
        r"C:\Program Files\КриптоПро\CSP",
        r"C:\Program Files (x86)\КриптоПро\CSP",
        r"C:\Program Files\КРИПТО-ПРО\CSP",
        r"C:\Program Files (x86)\КРИПТО-ПРО\CSP",
    ]
    _SEARCH_PATHS_LINUX = [
        "/opt/cprocsp/bin/amd64",
        "/opt/cprocsp/bin/ia32",
        "/opt/cprocsp/bin",
    ]

    MODE_CADESCOM = "cadescom"
    MODE_CRYPTCP = "cryptcp"
    MODE_DOTNET_CMS = "dotnet_cms"

    def __init__(self):
        self._cryptcp_path = None       # type: Optional[str]
        self._csp_version = None        # type: Optional[str]
        self._custom_path = None        # type: Optional[str]
        self._mode = None               # type: Optional[str]
        self._mode_checked = False
        self._cadescom_available = None  # type: Optional[bool]
        self._dotnet_cms_available = None  # type: Optional[bool]

    # ==================================================================
    # ОПРЕДЕЛЕНИЕ ДОСТУПНОГО МЕТОДА
    # ==================================================================

    def _detect_mode(self):
        if self._mode_checked:
            return self._mode
        self._mode_checked = True
        if self._check_cadescom():
            self._mode = self.MODE_CADESCOM
            logger.info("Метод подписания: CAdESCOM (COM-интерфейс)")
            return self._mode
        if self._find_cryptcp_exe():
            self._mode = self.MODE_CRYPTCP
            logger.info("Метод подписания: cryptcp (%s)", self._cryptcp_path)
            return self._mode
        if self._check_dotnet_cms():
            self._mode = self.MODE_DOTNET_CMS
            logger.info("Метод подписания: .NET CMS (PowerShell)")
            return self._mode
        logger.warning("Ни один метод подписания не доступен")
        return None

    def reset_cache(self):
        """Сбрасывает кэш — для повторного обнаружения при подключении токена."""
        self._mode_checked = False
        self._mode = None
        self._cadescom_available = None
        self._dotnet_cms_available = None
        self._cryptcp_path = None

    def _check_cadescom(self):
        if self._cadescom_available is not None:
            return self._cadescom_available
        if sys.platform != "win32":
            self._cadescom_available = False
            return False
        try:
            script = (
                '$result = "FAIL"; $ver = "unknown"; '
                'try { $null = New-Object -ComObject "CAdESCOM.CadesSignedData"; '
                '$result = "OK"; } catch { exit 0 } '
                'try { $about = New-Object -ComObject "CAdESCOM.About"; '
                '$v = $about.CSPVersion("", 80); '
                '$ver = "$($v.MajorVersion).$($v.MinorVersion)"; } catch { '
                'try { $about2 = New-Object -ComObject "CAdESCOM.About"; '
                '$ver = $about2.Version; } catch { } } '
                'Write-Output "$result|$ver"'
            )
            rc, out, err = self._run_ps_command(script, timeout=15)
            out = out.strip()
            if out.startswith("OK"):
                self._cadescom_available = True
                parts = out.split("|", 1)
                if len(parts) > 1 and parts[1] != "unknown":
                    self._csp_version = parts[1]
                return True
        except Exception as e:
            logger.debug("CAdESCOM check failed: %s", e)
        self._cadescom_available = False
        return False

    def _check_dotnet_cms(self):
        if self._dotnet_cms_available is not None:
            return self._dotnet_cms_available
        if sys.platform != "win32":
            self._dotnet_cms_available = False
            return False
        try:
            script = (
                'try { Add-Type -AssemblyName System.Security; '
                '$total = 0; '
                'foreach ($loc in @("CurrentUser","LocalMachine")) { '
                'foreach ($sn in @("My","Root","CA","TrustedPeople")) { '
                'try { $s = New-Object System.Security.Cryptography.X509Certificates.X509Store($sn,$loc); '
                '$s.Open("ReadOnly"); $total += $s.Certificates.Count; $s.Close(); } catch { } } } '
                'Write-Output "OK|$total"; '
                '} catch { Write-Output "FAIL|$($_.Exception.Message)" }'
            )
            rc, out, err = self._run_ps_command(script, timeout=15)
            if out.strip().startswith("OK"):
                self._dotnet_cms_available = True
                return True
        except Exception as e:
            logger.debug(".NET CMS check failed: %s", e)
        self._dotnet_cms_available = False
        return False

    # ==================================================================
    # POWERSHELL RUNNER
    # ==================================================================

    @staticmethod
    def _run_ps_command(script, timeout=30):
        """Запуск короткого PS-скрипта через -Command."""
        try:
            creation_flags = 0
            if hasattr(subprocess, 'CREATE_NO_WINDOW'):
                creation_flags = subprocess.CREATE_NO_WINDOW
            utf8_prefix = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-Command", utf8_prefix + script],
                capture_output=True, text=True, timeout=timeout,
                creationflags=creation_flags,
                encoding='utf-8', errors='replace')
            logger.debug("PS-Command rc=%d stdout=%s stderr=%s",
                         r.returncode,
                         (r.stdout or "")[:300],
                         (r.stderr or "")[:300])
            return r.returncode, r.stdout or "", r.stderr or ""
        except FileNotFoundError:
            return -1, "", "PowerShell not found"
        except subprocess.TimeoutExpired:
            return -1, "", "Timeout (%ds)" % timeout

    @staticmethod
    def _run_ps_file(script_content, timeout=120):
        """Запуск длинного PS-скрипта через временный .ps1 (UTF-8-sig)."""
        tmp_path = None
        try:
            utf8_header = '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n'
            with tempfile.NamedTemporaryFile(
                mode='w', suffix='.ps1', delete=False,
                encoding='utf-8-sig', dir=tempfile.gettempdir()
            ) as f:
                f.write(utf8_header + script_content)
                tmp_path = f.name
            creation_flags = 0
            if hasattr(subprocess, 'CREATE_NO_WINDOW'):
                creation_flags = subprocess.CREATE_NO_WINDOW
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-File", tmp_path],
                capture_output=True, text=True, timeout=timeout,
                creationflags=creation_flags,
                encoding='utf-8', errors='replace')
            logger.debug("PS-File rc=%d stdout=%s stderr=%s",
                         r.returncode,
                         (r.stdout or "")[:500],
                         (r.stderr or "")[:500])
            return r.returncode, r.stdout or "", r.stderr or ""
        except FileNotFoundError:
            return -1, "", "PowerShell not found"
        except subprocess.TimeoutExpired:
            return -1, "", "Timeout (%ds)" % timeout
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    # ==================================================================
    # ПУБЛИЧНЫЙ ИНТЕРФЕЙС
    # ==================================================================

    def set_custom_path(self, path):
        self._mode_checked = False
        self._mode = None
        if not path:
            self._custom_path = None
            self._cryptcp_path = None
            return False
        exe_name = "cryptcp.exe" if sys.platform == "win32" else "cryptcp"
        p = Path(path)
        if p.is_file() and p.name.lower() == exe_name.lower():
            self._custom_path = str(p.parent)
            self._cryptcp_path = str(p)
            return True
        candidate = os.path.join(path, exe_name)
        if os.path.isfile(candidate):
            self._custom_path = path
            self._cryptcp_path = candidate
            return True
        self._custom_path = path
        self._cryptcp_path = None
        return False

    def is_available(self):
        return self._detect_mode() is not None

    def get_mode_description(self):
        mode = self._detect_mode()
        if mode == self.MODE_CADESCOM:
            return "CAdESCOM (CSP %s)" % self.get_csp_version()
        elif mode == self.MODE_CRYPTCP:
            return "cryptcp (%s)" % self._cryptcp_path
        elif mode == self.MODE_DOTNET_CMS:
            return ".NET CMS (PowerShell)"
        return "Не найден (требуется установка компонентов)"

    def find_cryptcp(self):
        self._find_cryptcp_exe()
        if self._cryptcp_path:
            return self._cryptcp_path
        mode = self._detect_mode()
        if mode == self.MODE_CADESCOM:
            return "(CAdESCOM — cryptcp не требуется)"
        if mode == self.MODE_DOTNET_CMS:
            return "(.NET CMS — cryptcp не требуется)"
        return None

    def get_csp_version(self):
        if self._csp_version:
            return self._csp_version
        if self._cadescom_available and not self._csp_version:
            try:
                script = (
                    'try { $about = New-Object -ComObject "CAdESCOM.About"; '
                    '$ver = $about.CSPVersion("", 80); '
                    'Write-Output "$($ver.MajorVersion).$($ver.MinorVersion)"; '
                    '} catch { Write-Output "unknown" }')
                _, out, _ = self._run_ps_command(script, timeout=10)
                v = out.strip()
                if v and v != "unknown":
                    self._csp_version = v
                    return self._csp_version
            except Exception:
                pass
        cryptcp = self._find_cryptcp_exe()
        if cryptcp:
            try:
                r = subprocess.run([cryptcp], capture_output=True, text=True,
                                   timeout=10, encoding=self._encoding(),
                                   errors='replace')
                out = (r.stdout or "") + (r.stderr or "")
                if "5.0" in out:
                    self._csp_version = "5.0"
                elif "4.0" in out:
                    self._csp_version = "4.0"
            except Exception:
                pass
        if not self._csp_version and sys.platform == "win32":
            try:
                import winreg
                for reg_path in [
                    r"SOFTWARE\Crypto Pro\Cryptography\CurrentVersion",
                    r"SOFTWARE\CRYPTO-PRO\Cryptography\CurrentVersion",
                ]:
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                            reg_path) as key:
                            val, _ = winreg.QueryValueEx(key, "Version")
                            if val:
                                self._csp_version = str(val).strip()
                                return self._csp_version
                    except (FileNotFoundError, OSError):
                        continue
            except ImportError:
                pass
        if not self._csp_version:
            self._csp_version = "4.0"
        return self._csp_version

    # ==================================================================
    # СЕРТИФИКАТЫ
    # ==================================================================

    def get_certificates(self):
        if sys.platform == "win32":
            certs = self._get_certs_powershell()
            if certs:
                return certs
        certmgr = self._find_certmgr()
        if certmgr:
            certs = self._list_certs_exe(certmgr)
            if certs:
                return certs
        cryptcp = self._find_cryptcp_exe()
        if cryptcp:
            certs = self._list_certs_exe(cryptcp)
            if certs:
                return certs
        return []

    def _get_certs_powershell(self):
        script = r'''
$allCerts = @()
$seen = @{}
$stores = @(
    @("CurrentUser","My"),@("LocalMachine","My"),
    @("CurrentUser","Root"),@("LocalMachine","Root"),
    @("CurrentUser","CA"),@("LocalMachine","CA"),
    @("CurrentUser","TrustedPeople"),@("LocalMachine","TrustedPeople")
)
foreach ($s in $stores) {
    $loc = $s[0]; $name = $s[1]
    try {
        $path = "Cert:\$loc\$name"
        $certs = Get-ChildItem $path -ErrorAction SilentlyContinue
        foreach ($c in $certs) {
            $thumb = $c.Thumbprint
            if ($seen.ContainsKey($thumb)) { continue }
            $seen[$thumb] = $true
            Write-Output "===CERT==="
            Write-Output "Thumbprint: $thumb"
            Write-Output "Subject: $($c.Subject)"
            Write-Output "ValidTo: $($c.NotAfter.ToString('dd.MM.yyyy HH:mm:ss'))"
            Write-Output "Issuer: $($c.Issuer)"
            Write-Output "HasPrivateKey: $($c.HasPrivateKey)"
            Write-Output "Store: $loc\$name"
        }
    } catch { }
}
Write-Output "===END==="
'''
        try:
            rc, out, err = self._run_ps_file(script, timeout=20)
            if "===CERT===" not in out:
                return []
            certs = []
            current = {}
            for line in out.splitlines():
                line = line.strip()
                if line == "===CERT===":
                    if current.get("thumbprint"):
                        certs.append(current)
                    current = {}
                elif line == "===END===":
                    if current.get("thumbprint"):
                        certs.append(current)
                    break
                elif ": " in line:
                    key, val = line.split(": ", 1)
                    key = key.strip().lower()
                    val = val.strip()
                    if key == "thumbprint":
                        current["thumbprint"] = val
                    elif key == "subject":
                        current["subject"] = val
                    elif key == "validto":
                        current["valid_to"] = val
                    elif key == "issuer":
                        current["issuer"] = val
                    elif key == "store":
                        current["store"] = val
                    elif key == "hasprivatekey":
                        current["has_private_key"] = val
            # Сортируем: с ключом — сверху
            with_key = [c for c in certs
                        if c.get("has_private_key", "").lower() == "true"]
            without_key = [c for c in certs
                           if c.get("has_private_key", "").lower() != "true"]
            return with_key + without_key
        except Exception as e:
            logger.debug("PS cert listing failed: %s", e)
            return []

    def _list_certs_exe(self, exe):
        stores = ["uMy", "lMy", "uRoot", "lRoot", "uCA", "lCA",
                  "uTrustedPeople", "lTrustedPeople"]
        all_certs = []
        seen = set()
        for store in stores:
            commands = [[exe, "-list", "-store", store],
                        [exe, "-list", "--store", store]]
            if store == "uMy":
                commands.append([exe, "-list"])
            for cmd in commands:
                try:
                    r = subprocess.run(cmd, capture_output=True, text=True,
                                       timeout=15, encoding=self._encoding(),
                                       errors='replace')
                    out = (r.stdout or "") + (r.stderr or "")
                    certs = self._parse_cert_output(out)
                    for cert in certs:
                        tp = cert.get("thumbprint", "")
                        if tp and tp not in seen:
                            seen.add(tp)
                            cert["store"] = store
                            all_certs.append(cert)
                    if certs:
                        break
                except Exception:
                    continue
        return all_certs

    @staticmethod
    def _parse_cert_output(output):
        certs = []
        current = {}
        for line in output.splitlines():
            s = line.strip()
            if not s:
                if current.get("thumbprint"):
                    certs.append(current)
                current = {}
                continue
            low = s.lower()
            if any(kw in low for kw in
                   ("sha1", "отпечаток", "хэш", "хеш", "fingerprint")):
                if ":" in s:
                    val = s.split(":", 1)[1].strip().replace(" ", "")
                    if len(val) >= 20:
                        current["thumbprint"] = val
            elif any(kw in low for kw in
                     ("subject", "субъект", "владелец", "кому выдан")):
                if ":" in s:
                    current["subject"] = s.split(":", 1)[1].strip()
            elif any(kw in low for kw in
                     ("не после", "not after", "valid to",
                      "действителен до", "истекает")):
                if ":" in s:
                    current["valid_to"] = s.split(":", 1)[1].strip()
            elif any(kw in low for kw in
                     ("issuer", "издатель", "кем выдан")):
                if ":" in s:
                    current["issuer"] = s.split(":", 1)[1].strip()
        if current.get("thumbprint"):
            certs.append(current)
        return certs

    # ==================================================================
    # ПОДПИСАНИЕ
    # ==================================================================

    def sign_file_detached(self, file_path, thumbprint, pin=None):
        file_path = Path(file_path)
        sig_path = file_path.parent / ("%s.sig" % file_path.name)

        for ext in (".sig", ".sgn", ".p7s", ".p7d"):
            old = file_path.parent / ("%s%s" % (file_path.name, ext))
            if old.exists():
                try:
                    old.unlink()
                except OSError:
                    pass

        methods = []
        if self._check_cadescom():
            methods.append((self.MODE_CADESCOM,
                            lambda: self._sign_cadescom(file_path, sig_path,
                                                        thumbprint, pin)))
        if self._find_cryptcp_exe():
            methods.append((self.MODE_CRYPTCP,
                            lambda: self._sign_cryptcp(file_path, sig_path,
                                                       thumbprint, pin)))
        if self._check_dotnet_cms():
            methods.append((self.MODE_DOTNET_CMS,
                            lambda: self._sign_dotnet_cms(file_path, sig_path,
                                                          thumbprint, pin)))

        if not methods:
            raise RuntimeError(
                "Не найден ни один метод подписания.\n"
                "Установите КриптоПро ЭЦП runtime (cadescom) или cryptcp.")

        last_error = ""
        for method_name, sign_fn in methods:
            try:
                logger.info("Попытка (%s): %s", method_name, file_path.name)
                result = sign_fn()
                # Проверяем что .sig не пустой
                if result.exists() and result.stat().st_size == 0:
                    raise RuntimeError(
                        "Файл подписи создан, но пустой (0 байт)")
                return result
            except Exception as e:
                last_error = str(e)
                logger.warning("%s не сработал: %s",
                               method_name, last_error[:200])
                if sig_path.exists():
                    try:
                        sig_path.unlink()
                    except OSError:
                        pass

        raise RuntimeError(
            "Не удалось подписать %s.\n\n"
            "Последняя ошибка:\n%s\n\n"
            "Проверьте: токен подключён, PIN верный, сертификат действителен."
            % (file_path.name, last_error))

    def _sign_cadescom(self, file_path, sig_path, thumbprint, pin):
        fp_escaped = str(file_path).replace("'", "''")
        sig_escaped = str(sig_path).replace("'", "''")
        thumb_escaped = thumbprint.replace("'", "''")
        pin_block = ""
        if pin:
            pin_block = ("\n    try { $signer.KeyPin = '%s' } catch { }"
                         % pin.replace("'", "''"))

        script = '''
$ErrorActionPreference = "Stop"

function Find-Certificate {
    param([string]$Thumbprint)
    $locations = @(2, 3)
    $storeNames = @("My", "Root", "CA", "TrustedPeople")
    foreach ($loc in $locations) {
        foreach ($storeName in $storeNames) {
            try {
                $store = New-Object -ComObject "CAdESCOM.Store"
                $store.Open($loc, $storeName, 2)
                $certs = $store.Certificates
                for ($i = 1; $i -le $certs.Count; $i++) {
                    $c = $certs.Item($i)
                    if ($c.Thumbprint -ieq $Thumbprint) { $store.Close(); return $c }
                }
                $store.Close()
            } catch { }
        }
    }
    $netLocations = @("CurrentUser", "LocalMachine")
    foreach ($netLoc in $netLocations) {
        foreach ($storeName in $storeNames) {
            try {
                $ns = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, $netLoc)
                $ns.Open("ReadOnly")
                $found = $ns.Certificates | Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1
                $ns.Close()
                if ($found) {
                    $loc2 = if ($netLoc -eq "CurrentUser") { 2 } else { 3 }
                    try {
                        $cs = New-Object -ComObject "CAdESCOM.Store"; $cs.Open($loc2, $storeName, 2)
                        $c2s = $cs.Certificates
                        for ($j = 1; $j -le $c2s.Count; $j++) {
                            $c2 = $c2s.Item($j)
                            if ($c2.Thumbprint -ieq $Thumbprint) { $cs.Close(); return $c2 }
                        }
                        $cs.Close()
                    } catch { }
                }
            } catch { }
        }
    }
    return $null
}

try {
    $cert = Find-Certificate -Thumbprint '%(thumb)s'
    if ($cert -eq $null) { Write-Error "CERT_NOT_FOUND: %(thumb)s"; exit 1 }
    $signer = New-Object -ComObject "CAdESCOM.CPSigner"
    $signer.Certificate = $cert
    try { $signer.Options = 1 } catch { }%(pin_block)s
    $bytes = [System.IO.File]::ReadAllBytes('%(fp)s')
    $b64 = [System.Convert]::ToBase64String($bytes)
    $sd = New-Object -ComObject "CAdESCOM.CadesSignedData"
    $signed = $false
    try { $sd.ContentEncoding = 1; $sd.Content = $b64
        $sig64 = $sd.SignCades($signer, 1, $true, 0); $signed = $true } catch { }
    if (-not $signed) {
        try { $sd2 = New-Object -ComObject "CAdESCOM.CadesSignedData"
            $sd2.Content = $b64; $sig64 = $sd2.SignCades($signer, 1, $true); $signed = $true } catch { } }
    if (-not $signed) {
        try { $sd3 = New-Object -ComObject "CAdESCOM.CadesSignedData"
            $sd3.Content = $b64; $sig64 = $sd3.SignCades($signer, 1); $signed = $true } catch { } }
    if (-not $signed) { Write-Error "SIGN_FAILED"; exit 1 }
    try { $sigBytes = [System.Convert]::FromBase64String($sig64)
        [System.IO.File]::WriteAllBytes('%(sig)s', $sigBytes)
    } catch { try { $enc = [System.Text.Encoding]::ASCII
        [System.IO.File]::WriteAllBytes('%(sig)s', $enc.GetBytes($sig64))
    } catch { [System.IO.File]::WriteAllText('%(sig)s', $sig64) } }
    if (Test-Path '%(sig)s') { Write-Output "OK" } else { Write-Error "SIG_NOT_CREATED"; exit 1 }
} catch { Write-Error $_.Exception.Message; exit 1 }
''' % {"thumb": thumb_escaped, "fp": fp_escaped,
       "sig": sig_escaped, "pin_block": pin_block}

        rc, out, err = self._run_ps_file(script, timeout=120)
        if "OK" in out and sig_path.exists():
            logger.info("Подпись (CAdESCOM): %s", sig_path)
            return sig_path
        error_msg = (err or out or "Неизвестная ошибка").strip()
        clean = []
        for line in error_msg.splitlines():
            line = line.strip()
            if line and not line.startswith("+") and not line.startswith("At "):
                for pfx in ("Write-Error :", "Write-Error:"):
                    line = line.replace(pfx, "").strip()
                if line:
                    clean.append(line)
        raise RuntimeError("CAdESCOM: %s\n%s" % (
            file_path.name, "\n".join(clean[:5])))

    def _sign_cryptcp(self, file_path, sig_path, thumbprint, pin):
        cryptcp = self._find_cryptcp_exe()
        if not cryptcp:
            raise RuntimeError("cryptcp не найден")
        commands = self._build_sign_commands(
            cryptcp, file_path, sig_path, thumbprint, pin)
        last_error = ""
        for label, cmd in commands:
            try:
                logger.debug("Попытка (%s): %s", label, ' '.join(cmd))
                r = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=120, encoding=self._encoding(),
                    errors='replace', cwd=str(file_path.parent))
                found = self._find_sig_file(file_path)
                if found:
                    if found != sig_path:
                        found.rename(sig_path)
                    return sig_path
                last_error = (
                    (r.stderr or "") + " " + (r.stdout or "")).strip()
            except subprocess.TimeoutExpired:
                last_error = "Таймаут (120 сек)"
            except Exception as e:
                last_error = str(e)
        raise RuntimeError("cryptcp: %s\n%s" % (file_path.name, last_error))

    def _sign_dotnet_cms(self, file_path, sig_path, thumbprint, pin):
        fp_e = str(file_path).replace("'", "''")
        sig_e = str(sig_path).replace("'", "''")
        th_e = thumbprint.replace("'", "''")
        script = '''
$ErrorActionPreference = "Stop"
try {
    Add-Type -AssemblyName System.Security
    $cert = $null
    foreach ($loc in @("CurrentUser","LocalMachine")) {
        foreach ($sn in @("My","Root","CA","TrustedPeople")) {
            try { $s = New-Object System.Security.Cryptography.X509Certificates.X509Store($sn,$loc)
                $s.Open("ReadOnly")
                $f = $s.Certificates | Where-Object { $_.Thumbprint -eq '%(th)s' } | Select-Object -First 1
                $s.Close()
                if ($f) { $cert = $f; break }
            } catch { } }
        if ($cert) { break } }
    if ($cert -eq $null) { Write-Error "CERT_NOT_FOUND"; exit 1 }
    $content = [System.IO.File]::ReadAllBytes('%(fp)s')
    $ci = New-Object System.Security.Cryptography.Pkcs.ContentInfo(,$content)
    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms($ci, $true)
    $cmsSigner = New-Object System.Security.Cryptography.Pkcs.CmsSigner($cert)
    $cmsSigner.IncludeOption = "EndCertOnly"
    $cms.ComputeSignature($cmsSigner)
    [System.IO.File]::WriteAllBytes('%(sig)s', $cms.Encode())
    Write-Output "OK"
} catch { Write-Error $_.Exception.Message; exit 1 }
''' % {"th": th_e, "fp": fp_e, "sig": sig_e}
        rc, out, err = self._run_ps_file(script, timeout=120)
        if "OK" in out and sig_path.exists():
            return sig_path
        raise RuntimeError(".NET CMS: %s\n%s" % (
            file_path.name, (err or out or "Ошибка").strip()))

    def _build_sign_commands(self, cryptcp, fp, sig, thumb, pin):
        cmds = []

        def _p(c):
            if pin:
                c.extend(["-pin", pin])
            return c

        cmds.append(("CSP5-signf", _p([
            cryptcp, "-signf", "-detached", "-der",
            "-thumbprint", thumb, "-nochain"]) + [str(fp)]))
        cmds.append(("CSP4-signf", _p([
            cryptcp, "-signf", "-detach", "-der",
            "-thumbprint", thumb]) + [str(fp)]))
        cmds.append(("CSP4-sign", _p([
            cryptcp, "-sign", "-detach", "-der",
            "-thumbprint", thumb]) + [str(fp), str(sig)]))
        cmds.append(("min-signf", _p([
            cryptcp, "-signf", "-detached",
            "-thumbprint", thumb]) + [str(fp)]))
        cmds.append(("bare-signf", _p([
            cryptcp, "-signf",
            "-thumbprint", thumb]) + [str(fp)]))
        return cmds

    # ==================================================================
    # ПРОВЕРКА ПОДПИСИ
    # ==================================================================

    def verify_signature(self, file_path, sig_path):
        methods = []
        if self._check_cadescom():
            methods.append((self.MODE_CADESCOM,
                            lambda: self._verify_cadescom(
                                file_path, sig_path)))
        if self._find_cryptcp_exe():
            methods.append((self.MODE_CRYPTCP,
                            lambda: self._verify_cryptcp(
                                file_path, sig_path)))
        if self._check_dotnet_cms():
            methods.append((self.MODE_DOTNET_CMS,
                            lambda: self._verify_dotnet_cms(
                                file_path, sig_path)))
        for name, fn in methods:
            try:
                if fn():
                    logger.info("Подпись OK (%s): %s", name, sig_path)
                    return True
            except Exception as e:
                logger.debug("Проверка (%s) не удалась: %s", name, e)
        return False

    def verify_signature_detailed(self, file_path, sig_path):
        """Проверка с подробностями: информация о подписанте."""
        file_path = Path(file_path)
        sig_path = Path(sig_path)
        if not file_path.exists():
            return {"valid": False,
                    "error": "Файл не найден: %s" % file_path.name}
        if not sig_path.exists():
            return {"valid": False,
                    "error": "Подпись не найдена: %s" % sig_path.name}
        info = self._get_sig_info(sig_path)
        is_valid = self.verify_signature(file_path, sig_path)
        info["valid"] = is_valid
        if not is_valid and "error" not in info:
            info["error"] = "Подпись не прошла проверку"
        return info

    def _get_sig_info(self, sig_path):
        """Извлекает информацию о подписанте из .sig файла."""
        sig_e = str(sig_path).replace("'", "''")
        script = '''
try {
    Add-Type -AssemblyName System.Security
    $sigBytes = [System.IO.File]::ReadAllBytes('%(sig)s')
    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
    $cms.Decode($sigBytes)
    foreach ($si in $cms.SignerInfos) {
        $cert = $si.Certificate
        Write-Output "Subject: $($cert.Subject)"
        Write-Output "Issuer: $($cert.Issuer)"
        Write-Output "ValidFrom: $($cert.NotBefore.ToString('dd.MM.yyyy'))"
        Write-Output "ValidTo: $($cert.NotAfter.ToString('dd.MM.yyyy'))"
        Write-Output "Thumbprint: $($cert.Thumbprint)"
        Write-Output "SerialNumber: $($cert.SerialNumber)"
    }
    Write-Output "===DONE==="
} catch { Write-Output "ERROR: $($_.Exception.Message)" }
''' % {"sig": sig_e}
        info = {"signer_subject": "", "signer_issuer": "",
                "valid_from": "", "valid_to": "", "thumbprint": ""}
        try:
            rc, out, err = self._run_ps_file(script, timeout=15)
            for line in out.splitlines():
                line = line.strip()
                if ": " in line:
                    k, v = line.split(": ", 1)
                    k = k.strip().lower()
                    if k == "subject":
                        info["signer_subject"] = v
                    elif k == "issuer":
                        info["signer_issuer"] = v
                    elif k == "validfrom":
                        info["valid_from"] = v
                    elif k == "validto":
                        info["valid_to"] = v
                    elif k == "thumbprint":
                        info["thumbprint"] = v
                elif line.startswith("ERROR:"):
                    info["error"] = line.replace("ERROR:", "").strip()
        except Exception as e:
            info["error"] = str(e)
        return info

    def _verify_cadescom(self, file_path, sig_path):
        fp_e = str(file_path).replace("'", "''")
        sig_e = str(sig_path).replace("'", "''")
        script = '''
try {
    $content = [System.IO.File]::ReadAllBytes('%(fp)s')
    $b64c = [System.Convert]::ToBase64String($content)
    $sigBytes = [System.IO.File]::ReadAllBytes('%(sig)s')
    $b64s = [System.Convert]::ToBase64String($sigBytes)
    $sd = New-Object -ComObject "CAdESCOM.CadesSignedData"
    $ok = $false
    try { $sd.ContentEncoding = 1; $sd.Content = $b64c; $sd.VerifyCades($b64s, 1, $true); $ok = $true } catch { }
    if (-not $ok) { try { $sd2 = New-Object -ComObject "CAdESCOM.CadesSignedData"
        $sd2.Content = $b64c; $sd2.VerifyCades($b64s, 1, $true); $ok = $true } catch { } }
    if (-not $ok) { try { $sd3 = New-Object -ComObject "CAdESCOM.CadesSignedData"
        $sd3.Content = $b64c; $sd3.VerifyCades($b64s, 1); $ok = $true } catch { } }
    if ($ok) { Write-Output "VERIFIED" } else { Write-Output "FAILED" }
} catch { Write-Output "FAILED: $($_.Exception.Message)" }
''' % {"fp": fp_e, "sig": sig_e}
        try:
            rc, out, err = self._run_ps_file(script, timeout=30)
            return "VERIFIED" in out
        except Exception:
            return False

    def _verify_cryptcp(self, file_path, sig_path):
        cryptcp = self._find_cryptcp_exe()
        if not cryptcp:
            return False
        for cmd in [
            [cryptcp, "-verify", "-detached",
             str(file_path), str(sig_path)],
            [cryptcp, "-verify", "-detach",
             str(file_path), str(sig_path)],
            [cryptcp, "-verify", str(sig_path)],
        ]:
            try:
                r = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=30, encoding=self._encoding(),
                    errors='replace')
                if r.returncode == 0:
                    return True
            except Exception:
                continue
        return False

    def _verify_dotnet_cms(self, file_path, sig_path):
        fp_e = str(file_path).replace("'", "''")
        sig_e = str(sig_path).replace("'", "''")
        script = '''
try { Add-Type -AssemblyName System.Security
    $c = [System.IO.File]::ReadAllBytes('%(fp)s')
    $s = [System.IO.File]::ReadAllBytes('%(sig)s')
    $ci = New-Object System.Security.Cryptography.Pkcs.ContentInfo(,$c)
    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms($ci, $true)
    $cms.Decode($s); $cms.CheckSignature($true)
    Write-Output "VERIFIED"
} catch { Write-Output "FAILED: $($_.Exception.Message)" }
''' % {"fp": fp_e, "sig": sig_e}
        try:
            rc, out, err = self._run_ps_file(script, timeout=30)
            return "VERIFIED" in out
        except Exception:
            return False

    # ==================================================================
    # ПОИСК CRYPTCP
    # ==================================================================

    def _encoding(self):
        return "cp866" if sys.platform == "win32" else "utf-8"

    def _find_cryptcp_exe(self):
        if self._cryptcp_path:
            return self._cryptcp_path
        exe_name = "cryptcp.exe" if sys.platform == "win32" else "cryptcp"
        if self._custom_path:
            c = os.path.join(self._custom_path, exe_name)
            if os.path.isfile(c):
                self._cryptcp_path = c
                return c
        found = shutil.which(exe_name)
        if found:
            self._cryptcp_path = found
            return found
        paths = (self._SEARCH_PATHS_WIN if sys.platform == "win32"
                 else self._SEARCH_PATHS_LINUX)
        for base in paths:
            c = os.path.join(base, exe_name)
            if os.path.isfile(c):
                self._cryptcp_path = c
                return c
        return None

    def _find_certmgr(self):
        cryptcp = self._find_cryptcp_exe()
        if not cryptcp:
            return None
        exe = "certmgr.exe" if sys.platform == "win32" else "certmgr"
        c = os.path.join(os.path.dirname(cryptcp), exe)
        if os.path.isfile(c):
            return c
        return shutil.which(exe)

    @staticmethod
    def _find_sig_file(file_path):
        for ext in (".sig", ".sgn", ".p7s", ".p7d"):
            c = file_path.parent / ("%s%s" % (file_path.name, ext))
            if c.exists():
                return c
        return None

