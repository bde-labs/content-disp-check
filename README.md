# content-disp-check

The same `Content-Disposition` header gives different filenames in different readers, and a name that looks harmless in the raw header can decode to `../evil`.

[![Checks](https://github.com/bde-labs/content-disp-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/content-disp-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

`content-disp-check` reads one saved `Content-Disposition` header value and tells you which filename RFC 6266 picks, whether the decoded name is a risky thing to save, and whether simpler readers would pick a different name. It is offline, has no dependencies, never writes a file and never opens the path a header names.

## Quickstart (30 seconds)

```bash
uvx --from git+https://github.com/bde-labs/content-disp-check content-disp-check parse "attachment; filename*=UTF-8''%2e%2e%2fevil"
pipx install git+https://github.com/bde-labs/content-disp-check
python3 -B -m content_disp_check compare --file samples/traversal.txt
```

Give the header value as one argument, or save it in a file and use `--file` (one trailing LF or CRLF is dropped; any other line break is a `bad-header-byte` error). The `Content-Disposition:` prefix is optional. Add `--json` for machine output.

## Example

A server sends a safe-looking fallback name and a `filename*` that decodes to a path. RFC 6266 says the `filename*` wins:

```console
$ content-disp-check parse --file samples/traversal.txt
disposition-type: attachment
parameters: filename (quoted), filename* (ext)
chosen-name: "../report.pdf" from filename*
fallback-name: "report.pdf"
suggested-name: "report.pdf" (a suggestion, not a guarantee)
error path-separator name: decoded name has a path separator (/ or \); keep only the last segment (RFC 6266 section 4.3)
info filename-star-wins param 2: filename* wins over filename (RFC 6266 section 4.3); fallback for readers that ignore filename*: "report.pdf"
summary: 1 errors, 0 warnings, 1 info
```

Readers that ignore `filename*` (the curl manual says `curl -J` does) pick a different name than readers that follow the RFC:

```console
$ content-disp-check compare --file samples/traversal.txt
rfc-6266: "../report.pdf"
filename-only: "report.pdf"
first-param: "report.pdf"
note: compare only checks whether readers agree; run parse to check the name itself
error reader-disagreement header: readers pick different names and at least one has a path separator
summary: 1 errors, 0 warnings, 0 info
```

The RFC 6266 section 5 example with both parameters has no error; `filename*` wins and `filename` is the fallback:

```console
$ content-disp-check parse --file samples/rfc-euro.txt
disposition-type: attachment
parameters: filename (quoted), filename* (ext)
chosen-name: "\u20ac rates" from filename*
fallback-name: "EURO rates"
suggested-name: "\u20ac rates" (a suggestion, not a guarantee)
info filename-star-wins param 2: filename* wins over filename (RFC 6266 section 4.3); fallback for readers that ignore filename*: "EURO rates"
summary: 0 errors, 0 warnings, 1 info
```

A name that hides an executable extension, checked against the media type the response declared:

```console
$ content-disp-check parse --file samples/risky-exe.txt --content-type application/pdf
disposition-type: attachment
parameters: filename (quoted)
chosen-name: "invoice.pdf.exe" from filename
suggested-name: "invoice.pdf.exe" (a suggestion, not a guarantee)
warning risky-extension name: extension .exe can run code when opened (RFC 6266 section 4.3)
warning extension-type-mismatch name: extension "exe" does not match application/pdf (expected .pdf)
summary: 0 errors, 2 warnings, 0 info
```

Exit codes: `0` no error-level finding, `1` at least one error-level finding, `2` usage error or unreadable input.

## What it checks

`parse` reads the RFC 6266 section 4.1 grammar (token or quoted-string values, case-insensitive names, optional whitespace) and RFC 8187 section 3.2.1 `ext-value` (`charset'language'value-chars`, strict `%XX`, strict UTF-8). It picks the name by RFC 6266 section 4.3, then checks the decoded name.

| Code | Severity | Meaning |
|---|---|---|
| `bad-header-byte`, `syntax-error` | error | The value does not parse; no name is chosen. |
| `duplicate-param` | error | A parameter name repeats (RFC 6266 section 4.1 says the value is invalid). A repeated `filename` or `filename*` is not used. |
| `bad-ext-value`, `quoted-ext-value`, `unsupported-charset` | error | `filename*` cannot be decoded strictly, so it is not used. |
| `non-utf8-charset` | warning | `ISO-8859-1` instead of `UTF-8`; decoded anyway. |
| `empty-param` | warning | Nothing between two `;` separators. |
| `unknown-disposition-type` | info | Not `inline` or `attachment`; handle it like `attachment` (RFC 6266 section 4.2). |
| `filename-star-wins` | info | Both are present; `filename*` wins and `filename` is the fallback. |
| `star-invalid-fallback`, `no-usable-filename` | warning | `filename*` is not usable; the output names the only usable name, or none. |
| `no-filename` | info | Neither parameter is present. |
| `percent-in-plain`, `non-ascii-filename` | warning | Plain `filename` has `%XX` (some readers wrongly decode it) or bytes above 0x7E. |
| `path-separator`, `dot-name`, `empty-name` | error | The decoded name has `/` or `\`, is only dots and spaces (`.`, `..`, or a name Windows trims to nothing), or is empty. |
| `control-char`, `windows-colon` | error | C0, DEL or C1 characters; a drive prefix or `:` stream syntax. |
| `tilde-or-pipe`, `edge-whitespace`, `trailing-dot`, `device-name` | warning | Shell-special names, leading or trailing whitespace, a trailing dot, `CON`, `NUL`, `COM1`, `CONIN$` and the like. |
| `spoofing-char` | warning | Bidi controls or zero-width characters (RFC 8187 section 5). |
| `lookalike-separator` | warning | U+2215, U+2216, U+FF0F or U+FF3C, which some Windows conversions turn into real separators. |
| `risky-extension` | warning | `.exe .dll .bat .cmd .com .scr .msi .ps1 .vbs .js .jar .lnk`. |
| `extension-type-mismatch`, `unknown-content-type` | warning, info | With `--content-type`, the extension does not match a built-in table of 12 types. |
| `reader-disagreement`, `readers-differ` | error, info | `compare` only: readers pick different names (error when one name has a path separator). |

`suggested-name` keeps the last path segment, replaces control, bidi, zero-width and slash-lookalike characters and `:|<>?*"` with `_` (it never deletes them, so `a.e<ZWSP>xe` cannot become `a.exe`), trims whitespace and trailing dots, and prefixes `~` and device names with `_`. It is a suggestion, not a guarantee: it does not cap the length or check every file-system rule.

### The three readers in `compare`

- `rfc-6266`: the name `parse` chooses.
- `filename-only`: the first `filename`, no `%` decoding, `filename*` ignored (the behaviour the curl manual describes for `-J`).
- `first-param`: the first `filename` or `filename*` in header order; `filename*` is decoded leniently (bad UTF-8 becomes U+FFFD).

The last column below was measured once with Python 3.12.3 `email.message.Message.get_filename()` and is stored as a constant in the tests. Other versions and other libraries may differ.

| Header | rfc-6266 | filename-only | first-param | Python 3.12.3 email |
|---|---|---|---|---|
| `Attachment; filename=example.html` | `"example.html"` | `"example.html"` | `"example.html"` | `"example.html"` |
| `INLINE; FILENAME= "an example.html"` | `"an example.html"` | `"an example.html"` | `"an example.html"` | `"an example.html"` |
| `attachment; filename*= UTF-8''%e2%82%ac%20rates` | `"\u20ac rates"` | none | `"\u20ac rates"` | `"\u20ac rates"` |
| `attachment; filename="EURO rates"; filename*=utf-8''%e2%82%ac%20rates` | `"\u20ac rates"` | `"EURO rates"` | `"EURO rates"` | `"EURO rates"` |
| `attachment; filename="a.txt"; filename="b.txt"` | none | `"a.txt"` | `"a.txt"` | `"a.txt"` |
| `attachment; filename*=UTF-8''%2e%2e%2fevil` | `"../evil"` | none | `"../evil"` | `"../evil"` |
| `attachment; filename*=UTF-8'%e2%82%ac` | none | none | `"UTF-8'\u20ac"` | `"UTF-8'\ufffd\ufffd\ufffd"` |
| `attachment; filename*="UTF-8''x"` | none | none | `"x"` | `"x"` |
| `attachment; filename="../../etc/passwd"` | `"../../etc/passwd"` | `"../../etc/passwd"` | `"../../etc/passwd"` | `"../../etc/passwd"` |
| `attachment; filename="report.pdf"; filename*=UTF-8''%2e%2e%2freport.pdf` | `"../report.pdf"` | `"report.pdf"` | `"report.pdf"` | `"report.pdf"` |

## Scope and non-goals

- A server-chosen filename is untrusted input. This tool only reports. Your code must still choose its own safe name and its own directory.
- "No finding" is not a statement that a name is safe.
- Not covered: RFC 2231 continuations (`filename*0=`), `multipart/form-data` names (RFC 7578), email MIME headers, language-tag validation, Unicode normalization, and file-system rules beyond the ones listed above.
- It reads one header value of at most 8192 bytes. It makes no network call and writes no file.

## Contributing

Issues, new made-up header fixtures, and pull requests are welcome. Please add a test for every new finding and keep the tool stdlib-only. Run `bash check` before you open a pull request.

License: MIT.
