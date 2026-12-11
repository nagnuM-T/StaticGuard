"""StaticGuard v0.2: dosyayı çalıştırmadan yapılan yerel statik analiz."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import ipaddress
import math
import re

VERSION = "0.2.0"
MAX_BYTES = 20 * 1024 * 1024
RULES_PATH = Path(__file__).resolve().parent / "rules" / "egitim_kurallari.yar"
API_NAMES = (
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "NtCreateThreadEx", "OpenProcess", "URLDownloadToFile",
    "WinExec", "ShellExecute", "IsDebuggerPresent",
)
ASCII = re.compile(rb"[\x20-\x7e]{5,}")
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
URL = re.compile(r"https?://[^\s\"'<>]{3,}", re.IGNORECASE)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def shannon_entropy(data: bytes) -> float:
    """0-8 arası Shannon entropisi; tek başına zararlılık ölçüsü değildir."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((k / n) * math.log2(k / n) for k in counts.values())


def detect_type(data: bytes) -> str:
    """Dosya uzantısına güvenmeden imza (magic bytes) ile tür tahmini."""
    signatures = [
        (b"MZ", "MZ (olası Windows EXE/DLL)"),
        (b"\x7fELF", "Linux ELF"),
        (b"%PDF-", "PDF"),
        (b"PK\x03\x04", "ZIP / Office / JAR"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"\xff\xd8\xff", "JPEG"),
    ]
    for magic, name in signatures:
        if data.startswith(magic):
            return name
    try:
        text = data[:4096].decode("utf-8")
        if text and all(ch.isprintable() or ch.isspace() for ch in text):
            return "UTF-8 metin"
    except UnicodeDecodeError:
        pass
    return "Bilinmeyen / başka biçim"


def extract_strings(data: bytes, limit: int = 180) -> list[dict]:
    """Okunabilir ASCII ve UTF-16LE metinleri ofsetleriyle döndürür."""
    items = []
    seen = set()
    for regex, encoding in ((ASCII, "ascii"), (WIDE, "utf-16le")):
        for match in regex.finditer(data):
            raw = match.group(0)
            value = raw.decode(encoding, errors="replace")[:300]
            marker = (match.start(), value)
            if marker not in seen:
                seen.add(marker)
                items.append({"offset": match.start(), "kodlama": encoding.upper(), "metin": value})
            if len(items) >= limit * 2:
                break
    items.sort(key=lambda row: row["offset"])
    return items[:limit]


def hex_preview(data: bytes, max_bytes: int = 256) -> str:
    """İlk 256 baytı klasik hex dump olarak gösterir."""
    result = []
    for offset in range(0, min(len(data), max_bytes), 16):
        chunk = data[offset:offset + 16]
        hex_area = " ".join(f"{value:02X}" for value in chunk)
        ascii_area = "".join(chr(v) if 32 <= v <= 126 else "." for v in chunk)
        result.append(f"{offset:08X}  {hex_area:<47}  |{ascii_area}|")
    return "\n".join(result)


def inspect_pe(data: bytes) -> tuple[dict | None, list[str]]:
    if not data.startswith(b"MZ"):
        return None, []
    try:
        import pefile
    except ImportError:
        return None, ["pefile kurulu değil; PE analizi yapılamadı."]
    try:
        pe = pefile.PE(data=data, fast_load=True)
        try:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            ])
            imports = []
            for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:40]:
                dll_name = dll.dll.decode("ascii", "replace") if dll.dll else "Bilinmeyen DLL"
                for item in dll.imports[:120]:
                    function = (item.name.decode("ascii", "replace") if item.name else f"ordinal:{item.ordinal}")
                    imports.append({"dll": dll_name, "fonksiyon": function})
            sections = []
            for section in pe.sections[:50]:
                name = section.Name.rstrip(b"\x00").decode("ascii", "replace")
                sections.append({
                    "bolum": name,
                    "ham_boyut": int(section.SizeOfRawData),
                    "entropi": round(shannon_entropy(section.get_data()[:4 * 1024 * 1024]), 3),
                })
            exports = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for item in pe.DIRECTORY_ENTRY_EXPORT.symbols[:100]:
                    if item.name:
                        exports.append(item.name.decode("ascii", "replace"))
            machine = int(pe.FILE_HEADER.Machine)
            return {
                "mimari": {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64"}.get(machine, hex(machine)),
                "giris_noktasi_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "bolumler": sections,
                "importlar": imports[:250],
                "exportlar": exports,
            }, []
        finally:
            pe.close()
    except Exception as exc:
        return None, [f"MZ tespit edildi fakat geçerli PE ayrıştırılamadı: {type(exc).__name__}"]


def scan_yara(data: bytes) -> tuple[list[str], list[str]]:
    try:
        import yara_x
    except ImportError:
        return [], ["yara-x kurulu değil; YARA-X taraması yapılamadı."]
    try:
        rules = yara_x.compile(RULES_PATH.read_text(encoding="utf-8"))
        scanner = yara_x.Scanner(rules)
        scanner.set_timeout(5)
        matches = scanner.scan(data)
        return [rule.identifier for rule in matches.matching_rules], []
    except Exception as exc:
        return [], [f"YARA-X hata verdi: {type(exc).__name__}: {str(exc)[:130]}"]


def analyze(data: bytes, filename: str = "isimsiz") -> dict:
    """Analiz dosyayı ASLA başlatmaz veya kaydetmez; baytları okur."""
    if not data:
        raise ValueError("Boş dosya analiz edilemez.")
    if len(data) > MAX_BYTES:
        raise ValueError("Dosya boyutu 20 MiB sınırını aşıyor.")
    file_type = detect_type(data)
    entropy = round(shannon_entropy(data), 3)
    strings = extract_strings(data)
    pe, pe_warnings = inspect_pe(data)
    if pe:
        file_type = "Windows PE (EXE/DLL)"
    all_strings = [row["metin"] for row in strings]
    imports = [row["fonksiyon"] for row in pe["importlar"]] if pe else []
    combined = "\n".join(all_strings + imports).lower()
    apis = [api for api in API_NAMES if api.lower() in combined]
    urls = sorted({m.group(0).rstrip(".,;)") for value in all_strings for m in URL.finditer(value)})[:30]
    ips = []
    for candidate in sorted({m.group(0) for value in all_strings for m in IPV4.finditer(value)}):
        try:
            ipaddress.IPv4Address(candidate)
            ips.append(candidate)
        except ipaddress.AddressValueError:
            pass
    yara_matches, yara_warnings = scan_yara(data)

    findings = []
    def add(title: str, point: int, evidence: str) -> None:
        findings.append({"bulgu": title, "puan": point, "kanit": evidence})

    if len(apis) >= 2:
        add("Birden fazla şüpheli API adı", 25 if pe else 10, ", ".join(apis))
    elif pe and apis:
        add("İncelenmesi gereken PE importu / API", 10, ", ".join(apis))
    if "powershell -encodedcommand" in combined or "powershell -enc" in combined:
        add("Kodlanmış PowerShell komut göstergesi", 15, "Dosyada ilgili metin bulundu; çalıştırıldığı kanıtlanmadı.")
    if pe:
        high = [row["bolum"] for row in pe["bolumler"] if row["ham_boyut"] >= 4096 and row["entropi"] >= 7.2]
        if high:
            add("Yüksek entropili PE bölümü", 10, ", ".join(high))
    elif len(data) >= 4096 and entropy >= 7.5:
        add("Yüksek genel entropi", 5, f"Entropi {entropy}/8")
    if yara_matches:
        add("YARA-X öğretici kural eşleşmesi", min(30, 15 * len(yara_matches)), ", ".join(yara_matches))

    score = min(100, sum(row["puan"] for row in findings))
    risk = "Yüksek" if score >= 60 else "Orta" if score >= 30 else "Düşük"
    notes = pe_warnings + yara_warnings
    if file_type == "UTF-8 metin" and findings:
        notes.append("Metin dosyasında işaretleyiciler bulundu. Bu, dosyanın zararlı veya çalıştırılabilir olduğunu göstermez.")

    return {
        "uygulama": f"StaticGuard v{VERSION}",
        "analiz_zamani_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dosya_adi": Path(filename).name,
        "boyut_bayt": len(data),
        "dosya_turu": file_type,
        "hash": {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "entropi": entropy,
        "metinler": strings,
        "url": urls,
        "ip_adresleri": ips[:30],
        "api_gostergeleri": apis,
        "pe": pe,
        "yara_eslesmeleri": yara_matches,
        "bulgular": findings,
        "risk_puani": score,
        "risk_seviyesi": risk,
        "hex_onizleme": hex_preview(data),
        "uyarilar": notes,
        "aciklama": "Bu bulgular kesin zararlılık tespiti değildir; statik kanıtların eğitim amaçlı değerlendirmesidir.",
    }
