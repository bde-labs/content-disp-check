"""Finding records, a per-code cap, and safe display of text."""

from typing import Dict, List, NamedTuple, Tuple

SEVERITIES = ("error", "warning", "info")
CAP_PER_CODE = 20


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str


def escape(text: str) -> str:
    """Characters 0x20 to 0x7E stay as they are, except that a backslash or
    a double quote gets a backslash in front. Every other character becomes
    \\xNN, \\uNNNN or \\UNNNNNNNN, so output is ASCII and one line."""
    parts: List[str] = []
    for char in text:
        point = ord(char)
        if char in ('"', "\\"):
            parts.append("\\" + char)
        elif 0x20 <= point <= 0x7E:
            parts.append(char)
        elif point <= 0xFF:
            parts.append("\\x%02x" % point)
        elif point <= 0xFFFF:
            parts.append("\\u%04x" % point)
        else:
            parts.append("\\U%08x" % point)
    return "".join(parts)


def show(text: str, limit: int = 80) -> str:
    """Quote escape(text) for output; only the first `limit` characters are
    shown, the rest are counted."""
    out = '"' + escape(text[:limit]) + '"'
    if len(text) > limit:
        out += "...(+%d chars)" % (len(text) - limit)
    return out


class Collector:
    """Keeps findings, at most CAP_PER_CODE for each severity and code."""

    def __init__(self) -> None:
        self._kept: List[Finding] = []
        self._counts: Dict[Tuple[str, str], int] = {}

    def add(self, severity: str, code: str, where: str, message: str) -> None:
        if severity not in SEVERITIES:
            raise ValueError("unknown severity")
        key = (severity, code)
        count = self._counts.get(key, 0) + 1
        self._counts[key] = count
        if count <= CAP_PER_CODE:
            self._kept.append(Finding(severity, code, where, message))

    def extend(self, findings: List[Finding]) -> None:
        for finding in findings:
            self.add(*finding)

    def findings(self) -> List[Finding]:
        """Kept findings ordered errors, warnings, info (stable), plus one
        more-findings info line for each code that went over the cap."""
        out = list(self._kept)
        for (severity, code), count in sorted(self._counts.items()):
            if count > CAP_PER_CODE:
                out.append(Finding("info", "more-findings", "header",
                                   "%d more %s %s findings not shown" % (count - CAP_PER_CODE, severity, code)))
        return sorted(out, key=lambda f: SEVERITIES.index(f.severity))

    def totals(self) -> Dict[str, int]:
        """Every finding counted, including those over the cap."""
        totals = {name: 0 for name in SEVERITIES}
        for (severity, _code), count in self._counts.items():
            totals[severity] += count
        return totals
