import unittest

from content_disp_check.header import parse_header
from content_disp_check.names import (check_name, check_type, compare_readers, extension, lenient_decode,
                                      normal_type, reader_names, select_name, suggest_name)

# Ten made-up headers. Columns: header, rfc-6266, filename-only, first-param,
# and the value Python 3.12.3 email.message.Message.get_filename() returned
# when measured once on that version (a recorded constant, not a live call).
MEASURED = [
    ("Attachment; filename=example.html", "example.html", "example.html", "example.html", "example.html"),
    ('INLINE; FILENAME= "an example.html"', "an example.html", "an example.html", "an example.html", "an example.html"),
    ("attachment; filename*= UTF-8''%e2%82%ac%20rates", "\u20ac rates", None, "\u20ac rates", "\u20ac rates"),
    ("attachment; filename=\"EURO rates\"; filename*=utf-8''%e2%82%ac%20rates",
     "\u20ac rates", "EURO rates", "EURO rates", "EURO rates"),
    ('attachment; filename="a.txt"; filename="b.txt"', None, "a.txt", "a.txt", "a.txt"),
    ("attachment; filename*=UTF-8''%2e%2e%2fevil", "../evil", None, "../evil", "../evil"),
    ("attachment; filename*=UTF-8'%e2%82%ac", None, None, "UTF-8'\u20ac", "UTF-8'\ufffd\ufffd\ufffd"),
    ("attachment; filename*=\"UTF-8''x\"", None, None, "x", "x"),
    ('attachment; filename="../../etc/passwd"', "../../etc/passwd", "../../etc/passwd", "../../etc/passwd", "../../etc/passwd"),
    ("attachment; filename=\"report.pdf\"; filename*=UTF-8''%2e%2e%2freport.pdf",
     "../report.pdf", "report.pdf", "report.pdf", "report.pdf"),
]


def select(text):
    return select_name(parse_header(text.encode("latin-1")))


def kinds(findings):
    return [(f.severity, f.code) for f in findings]


class SelectionTests(unittest.TestCase):
    def test_rfc6266_section5_examples(self):
        cases = [
            ("Content-Disposition: Attachment; filename=example.html", "example.html", "filename"),
            ('Content-Disposition: INLINE; FILENAME= "an example.html"', "an example.html", "filename"),
            ("Content-Disposition: attachment; filename*= UTF-8''%e2%82%ac%20rates", "\u20ac rates", "filename*"),
            ("Content-Disposition: attachment; filename=\"EURO rates\"; filename*=utf-8''%e2%82%ac%20rates",
             "\u20ac rates", "filename*"),
        ]
        for text, name, source in cases:
            selection = select(text)
            self.assertEqual((selection.name, selection.source), (name, source), text)

    def test_selection_branches(self):
        cases = [  # header, name, source, fallback, findings (closed list of the branches)
            ("attachment; filename=a.txt", "a.txt", "filename", None, []),
            ("attachment; filename*=UTF-8''b.txt", "b.txt", "filename*", None, []),
            ("attachment; filename=a.txt; filename*=UTF-8''b.txt", "b.txt", "filename*", "a.txt",
             [("info", "filename-star-wins")]),
            ("attachment; filename*=UTF-8''%ff; filename=a.txt", "a.txt", "filename", None,
             [("warning", "star-invalid-fallback")]),
            ("attachment; filename*=UTF-8''%ff", None, None, None, [("warning", "no-usable-filename")]),
            ("attachment; filename=a; filename=b", None, None, None, [("warning", "no-usable-filename")]),
            ("attachment; filename*=UTF-8''x; filename*=UTF-8''y; filename=a.txt", "a.txt", "filename", None,
             [("warning", "star-invalid-fallback")]),
            ("attachment; filename=a; filename=b; filename*=UTF-8''c", "c", "filename*", None,
             [("info", "filename-star-wins")]),
            ("attachment; size=3", None, None, None, [("info", "no-filename")]),
            ("attachment; filename=a b", None, None, None, []),
        ]
        for text, name, source, fallback, found in cases:
            selection = select(text)
            self.assertEqual((selection.name, selection.source, selection.fallback), (name, source, fallback), text)
            self.assertEqual(kinds(selection.findings), found, text)
        self.assertIn('"a.txt"', select("attachment; filename=a.txt; filename*=UTF-8''b").findings[0].message)
        self.assertIn("none (filename is duplicated)", select(cases[7][0]).findings[0].message)

    def test_plain_filename_warnings(self):
        self.assertEqual(kinds(select('attachment; filename="%2e%2e%2fevil"').findings), [("warning", "percent-in-plain")])
        self.assertEqual(select('attachment; filename="%2e%2e%2fevil"').name, "%2e%2e%2fevil")
        self.assertEqual(kinds(select('attachment; filename="100%"').findings), [])
        self.assertEqual(kinds(select('attachment; filename="caf\xe9"').findings), [("warning", "non-ascii-filename")])
        self.assertEqual(select('attachment; filename="caf\xe9"').name, "caf\xe9")


class NameTests(unittest.TestCase):
    def test_path_separator_after_decoding(self):
        for text, name in (("attachment; filename*=UTF-8''%2e%2e%2fevil", "../evil"),
                           ("attachment; filename*=UTF-8''..%5Cevil", "..\\evil"),
                           ('attachment; filename="../../etc/passwd"', "../../etc/passwd")):
            selection = select(text)
            self.assertEqual(selection.name, name)
            self.assertIn(("error", "path-separator"), kinds(check_name(selection.name)))

    def test_name_checks(self):
        cases = [  # name, exact set of codes (closed list of the name checks)
            ("report.pdf", set()),
            ("", {"empty-name"}),
            (".", {"dot-name"}),
            ("..", {"dot-name"}),
            ("...", {"dot-name"}),
            (". .", {"dot-name"}),
            (".. ", {"dot-name", "edge-whitespace"}),
            ("a/b", {"path-separator"}),
            ("~x", {"tilde-or-pipe"}),
            ("a|b", {"tilde-or-pipe"}),
            ("a\x01b", {"control-char"}),
            ("a\x7fb", {"control-char"}),
            ("a\x85b", {"control-char"}),
            ("a\x9fb", {"control-char"}),
            ("a\xa0b", set()),
            (" a", {"edge-whitespace"}),
            ("a\u3000", {"edge-whitespace"}),
            ("a\t", {"edge-whitespace", "control-char"}),
            ("a.", {"trailing-dot"}),
            ("C:x", {"windows-colon"}),
            ("ab:c", {"windows-colon"}),
            ("CON", {"device-name"}),
            ("con.txt", {"device-name"}),
            ("Lpt9.log", {"device-name"}),
            ("nul .txt", {"device-name"}),
            ("COM0", set()),
            ("COM\xb9", {"device-name"}),
            ("conin$.txt", {"device-name"}),
            ("CONSOLE", set()),
            ("a\u202eb", {"spoofing-char"}),
            ("a\u061cb", {"spoofing-char"}),
            ("a\uff0fb", {"lookalike-separator"}),
            ("a\u2215b\uff3c", {"lookalike-separator"}),
            ("a\u200bb", {"spoofing-char"}),
            ("a\ufeffb", {"spoofing-char"}),
            ("x.exe", {"risky-extension"}),
            ("x.EXE. ", {"risky-extension", "edge-whitespace"}),
            ("x.exe.txt", set()),
            (".js", set()),
            ("run.ps1", {"risky-extension"}),
        ]
        for name, expected in cases:
            self.assertEqual({f.code for f in check_name(name)}, expected, ascii(name))
        severities = {f.code: f.severity for name, _ in cases for f in check_name(name)}
        self.assertEqual({code for code, sev in severities.items() if sev == "error"},
                         {"empty-name", "dot-name", "path-separator", "control-char", "windows-colon"})
        self.assertIn("drive prefix", check_name("C:x")[0].message)
        self.assertIn("stream", check_name("ab:c")[0].message)
        self.assertIn("2 control characters", check_name("\x00a\x01")[0].message)

    def test_extension(self):
        self.assertEqual([extension(n) for n in ("a.TXT", "a", ".bashrc", "a.b.c", "a.exe. .", "d/x.pdf\\y.zip")],
                         ["txt", "", "", "c", "exe", "zip"])

    def test_content_type(self):
        self.assertEqual(normal_type("Application/PDF; q=1"), "application/pdf")
        self.assertEqual(normal_type(" text/plain "), "text/plain")
        for bad in ("pdf", "text/", "/plain", "text/plain/x", "text /plain", ""):
            self.assertIsNone(normal_type(bad), bad)
        self.assertEqual(check_type("a.pdf", "application/pdf"), [])
        self.assertEqual(check_type("a.JPEG", "image/jpeg"), [])
        mismatch = check_type("invoice.pdf.exe", "application/pdf")
        self.assertEqual(kinds(mismatch), [("warning", "extension-type-mismatch")])
        self.assertIn('"exe"', mismatch[0].message)
        self.assertIn("none", check_type("README", "text/plain")[0].message)
        self.assertEqual(kinds(check_type("a.bin", "application/octet-stream")), [("info", "unknown-content-type")])

    def test_suggest_name(self):
        cases = [
            ("report.pdf", "report.pdf"),
            ("../evil", "evil"),
            ("a\\b/c.txt", "c.txt"),
            ("  x.txt. . ", "x.txt"),
            ("a\x00b\u202ec\u200b", "a_b_c_"),
            ('a<b>?*"c', "a_b____c"),
            ("x\uff0fy", "x_y"),
            ("C:x|y", "C_x_y"),
            ("~x", "_~x"),
            ("CON.txt", "_CON.txt"),
            ("..", "download"),
            ("dir/", "download"),
            (".", "download"),
            ("\u20ac rates", "\u20ac rates"),
        ]
        for name, expected in cases:
            self.assertEqual(suggest_name(name), expected, ascii(name))


    def test_suggest_never_joins_hidden_extension(self):
        for name in ("a.e\u200bxe", "a.e\x00xe", "a.e\u202exe", "evil.e\u2060xe", "x.e\u061cxe"):
            suggestion = suggest_name(name)
            self.assertNotEqual(extension(suggestion), "exe", ascii(name))
            self.assertEqual([f.code for f in check_name(suggestion)], [], ascii(name))


class ReaderTests(unittest.TestCase):
    def test_lenient_decode(self):
        self.assertEqual(lenient_decode("UTF-8''%e2%82%ac"), "\u20ac")
        self.assertEqual(lenient_decode("x'en'%2e%2E%2f"), "../")
        self.assertEqual(lenient_decode("UTF-8'%e2%82%ac"), "UTF-8'\u20ac")
        self.assertEqual(lenient_decode("UTF-8''%ff%zz%"), "\ufffd%zz%")
        self.assertEqual(lenient_decode("plain"), "plain")

    def test_readers_on_measured_headers(self):
        for text, rfc, plain_only, first, _python in MEASURED:
            names = reader_names(parse_header(text.encode("latin-1")))
            self.assertEqual(names, {"rfc-6266": rfc, "filename-only": plain_only, "first-param": first}, text)
        self.assertEqual(sum(1 for row in MEASURED if row[1] != row[4]), 5)

    def test_compare_findings(self):
        self.assertEqual(compare_readers({"rfc-6266": "a", "filename-only": "a", "first-param": "a"}), [])
        self.assertEqual(compare_readers({"rfc-6266": None, "filename-only": None, "first-param": None}), [])
        self.assertEqual(kinds(compare_readers({"rfc-6266": "b", "filename-only": "a", "first-param": "a"})),
                         [("info", "readers-differ")])
        self.assertEqual(kinds(compare_readers({"rfc-6266": None, "filename-only": "a", "first-param": "a"})),
                         [("info", "readers-differ")])
        for risky in ("../a", "..\\a"):
            self.assertEqual(kinds(compare_readers({"rfc-6266": risky, "filename-only": "a", "first-param": "a"})),
                             [("error", "reader-disagreement")])
            self.assertEqual(kinds(compare_readers({"rfc-6266": None, "filename-only": None, "first-param": risky})),
                             [("error", "reader-disagreement")])


if __name__ == "__main__":
    unittest.main()
