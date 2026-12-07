"""RFC 6266 section 4.1 grammar and RFC 8187 ext-value decoding.

The input is the bytes of one field value. Allowed bytes (fail closed):
HTAB, 0x20 to 0x7E, and 0x80 to 0xFF (obs-text, only inside a
quoted-string). Anything else stops the parse with bad-header-byte.
"""

from typing import List, NamedTuple, Optional, Tuple

from .findings import Finding, show

MAX_HEADER_BYTES = 8192
PREFIX = b"content-disposition:"
OWS = b" \t"
ALPHA_DIGIT = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
TCHAR = frozenset(ALPHA_DIGIT + b"!#$%&'*+-.^_`|~")
ATTR_CHAR = frozenset(ALPHA_DIGIT + b"!#$&+-.^_`|~")
CHARSET_CHAR = frozenset(ALPHA_DIGIT + b"!#$%&+-^_`{}~")
LANGUAGE_CHAR = frozenset(ALPHA_DIGIT + b"-")
HEX = b"0123456789ABCDEFabcdef"


class InputError(Exception):
    """Input that cannot be checked at all (exit code 2)."""


class Param(NamedTuple):
    index: int  # 1-based position in the header
    name: str  # as written
    key: str  # lower case, for matching
    form: str  # "token", "quoted" or "ext"
    text: str  # token, unquoted string, or raw ext-value, read as ISO-8859-1
    value: Optional[str]  # usable value; None for an unusable ext-value


class Header(NamedTuple):
    ok: bool  # False when a bad byte or a syntax error stopped the parse
    disposition_type: Optional[str]  # lower case
    params: List[Param]
    findings: List[Finding]


def _token(data: bytes, pos: int, end: int) -> int:
    while pos < end and data[pos] in TCHAR:
        pos += 1
    return pos


def _skip_ows(data: bytes, pos: int, end: int) -> int:
    while pos < end and data[pos] in OWS:
        pos += 1
    return pos


def _quoted(data: bytes, pos: int, end: int) -> Tuple[Optional[str], int]:
    """data[pos] is a double quote. Returns (text, next position), or
    (None, pos) when the string is not terminated."""
    out = bytearray()
    i = pos + 1
    while i < end:
        byte = data[i]
        if byte == 0x22:
            return out.decode("latin-1"), i + 1
        if byte == 0x5C:
            if i + 1 >= end:
                break
            out.append(data[i + 1])
            i += 2
            continue
        out.append(byte)
        i += 1
    return None, pos


def decode_ext(raw: bytes, where: str) -> Tuple[Optional[str], List[Finding]]:
    """Strict RFC 8187 section 3.2.1 decoding of charset'language'value-chars."""
    first = raw.find(b"'")
    second = raw.find(b"'", first + 1) if first >= 0 else -1
    if second < 0:
        return None, [Finding("error", "bad-ext-value", where, "ext-value needs charset'language'value with two single quotes")]
    charset, language, chars = raw[:first], raw[first + 1:second], raw[second + 1:]
    if not charset:
        return None, [Finding("error", "bad-ext-value", where, "ext-value has no charset (RFC 8187 section 3.2 requires one)")]
    if any(byte not in CHARSET_CHAR for byte in charset):
        return None, [Finding("error", "bad-ext-value", where, "charset has a character outside mime-charset")]
    if any(byte not in LANGUAGE_CHAR for byte in language):
        return None, [Finding("error", "bad-ext-value", where, "language has a character other than a letter, digit or '-'")]
    octets = bytearray()
    i = 0
    while i < len(chars):
        byte = chars[i]
        if byte == 0x25:
            pair = chars[i + 1:i + 3]
            if len(pair) != 2 or pair[0] not in HEX or pair[1] not in HEX:
                return None, [Finding("error", "bad-ext-value", where, "bad percent escape at value character %d" % i)]
            octets.append(int(pair, 16))
            i += 3
            continue
        if byte not in ATTR_CHAR:
            return None, [Finding("error", "bad-ext-value", where,
                                  "value character %d is not an attr-char and must be percent-encoded" % i)]
        octets.append(byte)
        i += 1
    name = charset.decode("ascii").lower()
    if name == "utf-8":
        try:
            return bytes(octets).decode("utf-8"), []
        except UnicodeDecodeError as err:
            return None, [Finding("error", "bad-ext-value", where, "decoded bytes are not valid UTF-8 (octet %d)" % err.start)]
    if name == "iso-8859-1":
        return bytes(octets).decode("latin-1"), [Finding(
            "warning", "non-utf8-charset", where,
            "charset ISO-8859-1: producers MUST use UTF-8 (RFC 8187 section 3.2.1); decoded as ISO-8859-1")]
    return None, [Finding("error", "unsupported-charset", where,
                          "charset is not UTF-8 or ISO-8859-1; the value is not decoded")]


def parse_header(data: bytes) -> Header:
    """Parse one Content-Disposition field value, with or without the
    'Content-Disposition:' prefix."""
    if len(data) > MAX_HEADER_BYTES:
        raise InputError("input is longer than %d bytes" % MAX_HEADER_BYTES)
    findings: List[Finding] = []
    params: List[Param] = []
    for offset, byte in enumerate(data):
        if not (byte == 0x09 or 0x20 <= byte <= 0x7E or byte >= 0x80):
            findings.append(Finding("error", "bad-header-byte", "byte %d" % offset,
                                    "byte \\x%02x is not allowed in a field value; parse stopped" % byte))
            return Header(False, None, params, findings)
    end = len(data)
    while end > 0 and data[end - 1] in OWS:
        end -= 1
    pos = _skip_ows(data, 0, end)
    if data[pos:pos + len(PREFIX)].lower() == PREFIX:
        pos = _skip_ows(data, pos + len(PREFIX), end)

    def stop(at: int, message: str) -> Header:
        findings.append(Finding("error", "syntax-error", "byte %d" % at, message + "; parse stopped"))
        return Header(False, dtype, params, findings)

    dtype: Optional[str] = None
    after = _token(data, pos, end)
    if after == pos:
        return stop(pos, "expected a disposition type (a token)")
    dtype = data[pos:after].decode("ascii").lower()
    if dtype not in ("inline", "attachment"):
        findings.append(Finding("info", "unknown-disposition-type", "header",
                                "disposition type %s is not inline or attachment; "
                                "RFC 6266 section 4.2 says handle it like attachment" % show(dtype)))
    pos = after
    while True:
        pos = _skip_ows(data, pos, end)
        if pos >= end:
            break
        if data[pos] != 0x3B:
            return stop(pos, "expected ';'")
        pos = _skip_ows(data, pos + 1, end)
        if pos >= end or data[pos] == 0x3B:
            findings.append(Finding("warning", "empty-param", "byte %d" % pos, "empty parameter between ';' separators"))
            continue
        after = _token(data, pos, end)
        if after == pos:
            return stop(pos, "expected a parameter name (a token)")
        name = data[pos:after].decode("ascii")
        index = len(params) + 1
        where = "param %d" % index
        pos = _skip_ows(data, after, end)
        if pos >= end or data[pos] != 0x3D:
            return stop(pos, "expected '=' after parameter %s" % show(name))
        pos = _skip_ows(data, pos + 1, end)
        if pos < end and data[pos] == 0x22:
            text, after = _quoted(data, pos, end)
            if text is None:
                return stop(pos, "unterminated quoted-string")
            if name.endswith("*"):
                findings.append(Finding("error", "quoted-ext-value", where,
                                        "%s uses a quoted-string; RFC 8187 section 3.2.2 does not allow it" % show(name)))
                params.append(Param(index, name, name.lower(), "ext", text, None))
            else:
                params.append(Param(index, name, name.lower(), "quoted", text, text))
            pos = after
            continue
        if name.endswith("*"):
            after = pos
            while after < end and data[after] not in b" \t;":
                after += 1
            if after == pos:
                return stop(pos, "expected an ext-value")
            raw = data[pos:after]
            if any(byte >= 0x80 for byte in raw):
                return stop(pos, "bytes above 0x7E are allowed only inside a quoted-string")
            value, more = decode_ext(raw, where)
            findings.extend(more)
            params.append(Param(index, name, name.lower(), "ext", raw.decode("latin-1"), value))
            pos = after
            continue
        after = _token(data, pos, end)
        if after == pos:
            return stop(pos, "expected a token or a quoted-string value")
        text = data[pos:after].decode("ascii")
        params.append(Param(index, name, name.lower(), "token", text, text))
        pos = after
    seen = {}
    for param in params:
        if param.key in seen:
            findings.append(Finding("error", "duplicate-param", "param %d" % param.index,
                                    "parameter %s repeats param %d; RFC 6266 section 4.1 says the value is invalid"
                                    % (show(param.key), seen[param.key])))
        else:
            seen[param.key] = param.index
    return Header(True, dtype, params, findings)
