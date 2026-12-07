"""Name selection (RFC 6266 section 4.3), safe-name checks on the decoded
name, a suggested name, and three readers to compare."""

import re
from typing import Dict, List, NamedTuple, Optional, Tuple

from .findings import Finding, show
from .header import Header

DEVICE_NAMES = frozenset(["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
                         + [port + digit for port in ("COM", "LPT") for digit in "123456789\xb9\xb2\xb3"])
SPOOFING = frozenset([0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
                      0x2066, 0x2067, 0x2068, 0x2069, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF])
WHITESPACE = frozenset([0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000]
                       + list(range(0x2000, 0x200B)))
LOOKALIKE_SEPARATORS = frozenset([0x2215, 0x2216, 0xFF0F, 0xFF3C])
REPLACED = ':|<>?*"'
RISKY_EXTENSIONS = ("exe", "dll", "bat", "cmd", "com", "scr", "msi", "ps1", "vbs", "js", "jar", "lnk")
TYPE_EXTENSIONS: Dict[str, Tuple[str, ...]] = {
    "text/plain": ("txt",),
    "text/html": ("html", "htm"),
    "text/csv": ("csv",),
    "text/css": ("css",),
    "application/json": ("json",),
    "application/xml": ("xml",),
    "application/pdf": ("pdf",),
    "application/zip": ("zip",),
    "application/gzip": ("gz",),
    "image/png": ("png",),
    "image/jpeg": ("jpg", "jpeg"),
    "image/gif": ("gif",),
}
MEDIA_TYPE = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+/[!#$%&'*+.^_`|~0-9a-z-]+\Z")
PERCENT_HEX = re.compile(r"%[0-9A-Fa-f]{2}")
READERS = ("rfc-6266", "filename-only", "first-param")


class Selection(NamedTuple):
    name: Optional[str]
    source: Optional[str]  # "filename*" or "filename"
    fallback: Optional[str]  # usable plain filename when filename* wins
    findings: List[Finding]


def select_name(header: Header) -> Selection:
    """RFC 6266 section 4.3: a usable filename* wins over filename. A
    duplicated parameter is not usable. No silent fallback."""
    findings: List[Finding] = []
    if not header.ok:
        return Selection(None, None, None, findings)
    plains = [p for p in header.params if p.key == "filename"]
    stars = [p for p in header.params if p.key == "filename*"]
    for param in plains:
        where = "param %d" % param.index
        if PERCENT_HEX.search(param.text):
            findings.append(Finding("warning", "percent-in-plain", where,
                                    "filename has %XX; RFC 6266 section 4.3 notes some readers wrongly decode it"))
        if any(ord(char) > 0x7E for char in param.text):
            findings.append(Finding("warning", "non-ascii-filename", where,
                                    "filename has bytes above 0x7E, read as ISO-8859-1; use filename* for non-ASCII names"))
    plain = plains[0].value if len(plains) == 1 else None
    star = stars[0].value if len(stars) == 1 else None
    if star is not None:
        if plains:
            fallback = show(plain) if plain is not None else "none (filename is duplicated)"
            findings.append(Finding("info", "filename-star-wins", "param %d" % stars[0].index,
                                    "filename* wins over filename (RFC 6266 section 4.3); fallback for readers "
                                    "that ignore filename*: %s" % fallback))
        return Selection(star, "filename*", plain, findings)
    if stars:
        if plain is not None:
            findings.append(Finding("warning", "star-invalid-fallback", "param %d" % stars[0].index,
                                    "filename* is not usable, so the only usable name is filename %s; "
                                    "a lenient reader may pick a different name" % show(plain)))
            return Selection(plain, "filename", None, findings)
        findings.append(Finding("warning", "no-usable-filename", "header", "filename* is not usable and there is no usable filename"))
        return Selection(None, None, None, findings)
    if plain is not None:
        return Selection(plain, "filename", None, findings)
    if plains:
        findings.append(Finding("warning", "no-usable-filename", "header", "filename is duplicated, so no name is usable"))
    else:
        findings.append(Finding("info", "no-filename", "header", "no filename or filename* parameter"))
    return Selection(None, None, None, findings)


def _is_control(char: str) -> bool:
    point = ord(char)
    return point < 0x20 or 0x7F <= point <= 0x9F


def last_segment(name: str) -> str:
    return re.split(r"[/\\]", name)[-1]


def extension(name: str) -> str:
    """Lower-case extension of the last segment after Windows drops trailing
    dots and spaces; empty when there is none."""
    base = last_segment(name).rstrip(". ")
    dot = base.rfind(".")
    return base[dot + 1:].lower() if dot > 0 else ""


def check_name(name: str) -> List[Finding]:
    """RFC 6266 section 4.3 and RFC 8187 section 5 checks on the decoded name."""
    where = "name"
    if name == "":
        return [Finding("error", "empty-name", where, "the chosen name is empty")]
    findings: List[Finding] = []
    if "/" in name or "\\" in name:
        findings.append(Finding("error", "path-separator", where,
                                "decoded name has a path separator (/ or \\); keep only the last segment (RFC 6266 section 4.3)"))
    dots_only = set(name) <= {".", " "}
    if dots_only:
        findings.append(Finding("error", "dot-name", where,
                                "name is only dots and spaces (., .., or a name Windows trims to nothing)"))
    if name.startswith("~") or "|" in name:
        findings.append(Finding("warning", "tilde-or-pipe", where, "name starts with ~ or has |, which shells treat specially"))
    controls = [i for i, char in enumerate(name) if _is_control(char)]
    if controls:
        findings.append(Finding("error", "control-char", where,
                                "name has %d control characters (C0, DEL or C1), first at character %d" % (len(controls), controls[0])))
    if ord(name[0]) in WHITESPACE or ord(name[-1]) in WHITESPACE:
        findings.append(Finding("warning", "edge-whitespace", where, "name has leading or trailing whitespace"))
    if name.endswith(".") and not dots_only:
        findings.append(Finding("warning", "trailing-dot", where, "name ends with a dot, which Windows drops"))
    if ":" in name:
        kind = "starts with a drive prefix" if re.match(r"[A-Za-z]:", name) else "has ':' (Windows stream syntax)"
        findings.append(Finding("error", "windows-colon", where, "name %s" % kind))
    if name.split(".")[0].rstrip(" ").upper() in DEVICE_NAMES:
        findings.append(Finding("warning", "device-name", where, "name is a Windows device name"))
    lookalike = [char for char in name if ord(char) in LOOKALIKE_SEPARATORS]
    if lookalike:
        findings.append(Finding("warning", "lookalike-separator", where,
                                "name has %d slash lookalikes (U+2215, U+2216, U+FF0F, U+FF3C) that some "
                                "Windows conversions turn into real separators" % len(lookalike)))
    spoof = [char for char in name if ord(char) in SPOOFING]
    if spoof:
        findings.append(Finding("warning", "spoofing-char", where,
                                "name has %d bidi or zero-width characters (RFC 8187 section 5)" % len(spoof)))
    ext = extension(name)
    if ext in RISKY_EXTENSIONS:
        findings.append(Finding("warning", "risky-extension", where,
                                "extension .%s can run code when opened (RFC 6266 section 4.3)" % ext))
    return findings


def normal_type(content_type: str) -> Optional[str]:
    """'type/subtype' in lower case, parameters dropped; None if malformed."""
    value = content_type.split(";")[0].strip(" \t").lower()
    return value if MEDIA_TYPE.match(value) else None


def check_type(name: str, media_type: str) -> List[Finding]:
    """Compare the name's extension with a built-in table of 12 media types."""
    expected = TYPE_EXTENSIONS.get(media_type)
    if expected is None:
        return [Finding("info", "unknown-content-type", "name",
                        "%s is not in the built-in table of 12 types; extension not compared" % show(media_type))]
    ext = extension(name)
    if ext in expected:
        return []
    return [Finding("warning", "extension-type-mismatch", "name",
                    "extension %s does not match %s (expected %s)"
                    % (show(ext) if ext else "none", media_type, ", ".join("." + e for e in expected)))]


def suggest_name(name: str) -> str:
    """A suggestion, not a guarantee: last segment; control, bidi, zero-width
    and slash-lookalike characters and :|<>?*" replaced with '_' (never
    deleted, so no hidden extension can join up); edge whitespace and
    trailing dots trimmed; '~' and device names prefixed with '_'."""
    base = "".join("_" if _is_control(c) or ord(c) in SPOOFING or ord(c) in LOOKALIKE_SEPARATORS or c in REPLACED
                   else c for c in last_segment(name))
    start, end = 0, len(base)
    while start < end and ord(base[start]) in WHITESPACE:
        start += 1
    while end > start and (ord(base[end - 1]) in WHITESPACE or base[end - 1] == "."):
        end -= 1
    base = base[start:end]
    if base in ("", "."):
        return "download"
    if base.startswith("~") or base.split(".")[0].rstrip(" ").upper() in DEVICE_NAMES:
        return "_" + base
    return base


def lenient_decode(text: str) -> str:
    """How a lenient reader decodes filename*: drop text up to the second
    single quote (if there are two), decode %XX, replace bad UTF-8 with U+FFFD."""
    first = text.find("'")
    second = text.find("'", first + 1) if first >= 0 else -1
    rest = text[second + 1:] if second >= 0 else text
    octets = bytearray()
    i = 0
    while i < len(rest):
        pair = rest[i + 1:i + 3]
        if rest[i] == "%" and len(pair) == 2 and all(c in "0123456789ABCDEFabcdef" for c in pair):
            octets.append(int(pair, 16))
            i += 3
        else:
            octets.extend(rest[i].encode("latin-1"))
            i += 1
    return octets.decode("utf-8", "replace")


def reader_names(header: Header) -> Dict[str, Optional[str]]:
    """rfc-6266: select_name. filename-only: the first filename, no %
    decoding, filename* ignored. first-param: the first filename or
    filename* in header order, filename* decoded leniently."""
    first_plain = next((p.text for p in header.params if p.key == "filename"), None)
    first_any = next((p for p in header.params if p.key in ("filename", "filename*")), None)
    first: Optional[str] = None
    if first_any is not None:
        first = first_any.text if first_any.key == "filename" else lenient_decode(first_any.text)
    return {"rfc-6266": select_name(header).name, "filename-only": first_plain, "first-param": first}


def compare_readers(names: Dict[str, Optional[str]]) -> List[Finding]:
    values = [names[reader] for reader in READERS]
    if len(set(values)) == 1:
        return []
    if any(v is not None and ("/" in v or "\\" in v) for v in values):
        return [Finding("error", "reader-disagreement", "header",
                        "readers pick different names and at least one has a path separator")]
    return [Finding("info", "readers-differ", "header", "readers pick different names")]
