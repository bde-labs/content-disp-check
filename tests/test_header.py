import unittest

from content_disp_check.findings import CAP_PER_CODE, Collector, show
from content_disp_check.header import MAX_HEADER_BYTES, InputError, decode_ext, parse_header


def codes(findings):
    return [f.code for f in findings]


class FindingTests(unittest.TestCase):
    def test_show_escapes(self):
        self.assertEqual(show('a"b\\c'), '"a\\"b\\\\c"')
        self.assertEqual(show("\x00\n\x7f\xe9\u20ac\U0001f600"), '"\\x00\\x0a\\x7f\\xe9\\u20ac\\U0001f600"')
        self.assertEqual(show("abcdef", limit=2), '"ab"...(+4 chars)')

    def test_collector_caps_and_orders(self):
        collector = Collector()
        collector.add("info", "i", "header", "m")
        for n in range(CAP_PER_CODE + 3):
            collector.add("error", "e", "param %d" % n, "m")
        collector.add("warning", "w", "header", "m")
        found = collector.findings()
        self.assertEqual([f.severity for f in found][:CAP_PER_CODE + 1], ["error"] * CAP_PER_CODE + ["warning"])
        self.assertEqual(found[-1].code, "more-findings")
        self.assertIn("3 more error e findings", found[-1].message)
        self.assertEqual(collector.totals(), {"error": CAP_PER_CODE + 3, "warning": 1, "info": 1})
        with self.assertRaises(ValueError):
            collector.add("fatal", "x", "header", "m")


class GrammarTests(unittest.TestCase):
    def test_prefix_case_and_whitespace(self):
        for text in (b"attachment; filename=a.txt",
                     b"Content-Disposition: attachment; filename=a.txt",
                     b"CONTENT-DISPOSITION:attachment;filename=a.txt",
                     b" \tATTACHMENT \t; \tFileName \t= \ta.txt \t"):
            header = parse_header(text)
            self.assertTrue(header.ok, text)
            self.assertEqual(header.findings, [])
            self.assertEqual(header.disposition_type, "attachment")
            self.assertEqual([(p.key, p.form, p.value) for p in header.params], [("filename", "token", "a.txt")])

    def test_quoted_string_escapes(self):
        header = parse_header(b'inline; filename="a\\"b\\\\c d"; x="\xe9"')
        self.assertTrue(header.ok)
        self.assertEqual([p.value for p in header.params], ['a"b\\c d', "\xe9"])
        self.assertEqual([p.form for p in header.params], ["quoted", "quoted"])

    def test_syntax_errors(self):
        cases = [
            (b"", 0, "expected a disposition type"),
            (b"   ", 0, "expected a disposition type"),
            (b"; filename=a", 0, "expected a disposition type"),
            (b"attachment filename=a", 11, "expected ';'"),
            (b"attachment; =a", 12, "expected a parameter name"),
            (b"attachment; filename", 20, "expected '=' after parameter"),
            (b"attachment; filename a", 21, "expected '=' after parameter"),
            (b"attachment; filename=", 21, "expected a token or a quoted-string value"),
            (b"attachment; filename=;", 21, "expected a token or a quoted-string value"),
            (b"attachment; filename=../a", 23, "expected ';'"),
            (b"attachment; filename=a b", 23, "expected ';'"),
            (b'attachment; filename="abc', 21, "unterminated quoted-string"),
            (b'attachment; filename="abc\\"', 21, "unterminated quoted-string"),
            (b"attachment; filename=\xe9", 21, "expected a token or a quoted-string value"),
            (b"attachment; filename*=", 22, "expected an ext-value"),
            (b"attachment; filename*=UTF-8''\xe9", 22, "bytes above 0x7E are allowed only inside a quoted-string"),
        ]
        for text, offset, message in cases:
            header = parse_header(text)
            self.assertFalse(header.ok, text)
            self.assertEqual(codes(header.findings), ["syntax-error"], text)
            self.assertEqual(header.findings[0].where, "byte %d" % offset, text)
            self.assertIn(message, header.findings[0].message, text)
            self.assertIn("parse stopped", header.findings[0].message, text)

    def test_bad_header_bytes(self):
        for byte in (0x00, 0x0A, 0x0D, 0x1F, 0x7F):
            text = b"attachment; filename=a" + bytes([byte]) + b"b"
            header = parse_header(text)
            self.assertFalse(header.ok)
            self.assertEqual(codes(header.findings), ["bad-header-byte"])
            self.assertEqual(header.findings[0].where, "byte 22")
            self.assertIn("\\x%02x" % byte, header.findings[0].message)
        self.assertTrue(parse_header(b'attachment;\tfilename="a\tb"').ok)

    def test_empty_params(self):
        header = parse_header(b"attachment;; filename=a;")
        self.assertTrue(header.ok)
        self.assertEqual(codes(header.findings), ["empty-param", "empty-param"])
        self.assertEqual([p.value for p in header.params], ["a"])

    def test_disposition_types(self):
        self.assertEqual(parse_header(b"INLINE").findings, [])
        self.assertEqual(parse_header(b"Attachment").findings, [])
        header = parse_header(b"form-data; name=x")
        self.assertEqual(header.disposition_type, "form-data")
        self.assertEqual([(f.severity, f.code) for f in header.findings], [("info", "unknown-disposition-type")])

    def test_duplicate_params(self):
        header = parse_header(b"attachment; filename=a; FILENAME=b; filename*=UTF-8''c; Filename=d")
        self.assertTrue(header.ok)
        self.assertEqual([(f.code, f.where) for f in header.findings],
                         [("duplicate-param", "param 2"), ("duplicate-param", "param 4")])
        self.assertTrue(all(f.severity == "error" for f in header.findings))

    def test_size_limit(self):
        text = b"attachment; filename=" + b"a" * (MAX_HEADER_BYTES - 21)
        self.assertEqual(len(text), MAX_HEADER_BYTES)
        self.assertTrue(parse_header(text).ok)
        with self.assertRaises(InputError):
            parse_header(text + b"a")


class ExtValueTests(unittest.TestCase):
    def test_rfc_vectors(self):
        self.assertEqual(decode_ext(b"UTF-8''%e2%82%ac%20rates", "p"), ("\u20ac rates", []))
        self.assertEqual(decode_ext(b"utf-8'en'%C2%A3%20rates", "p"), ("\xa3 rates", []))
        self.assertEqual(decode_ext(b"UTF-8''%c2%a3%20and%20%e2%82%ac%20rates", "p"), ("\xa3 and \u20ac rates", []))
        self.assertEqual(decode_ext(b"UTF-8'en-GB'a!#$&+-.^_`|~Z9", "p"), ("a!#$&+-.^_`|~Z9", []))
        self.assertEqual(decode_ext(b"UTF-8''", "p"), ("", []))

    def test_bad_ext_values(self):
        for raw in (b"abc", b"UTF-8'abc", b"''abc", b"UTF(8)''a", b"UTF-8'e_n'a", b"UTF-8''%zz",
                    b"UTF-8''%e", b"UTF-8''a%", b"UTF-8''a*b", b"UTF-8''a'b", b"UTF-8''a{b", b"UTF-8''a\"b",
                    b"UTF-8''%ff", b"UTF-8''%e2%82", b"UTF-8''%ed%a0%80", b"UTF-8''%c0%af"):
            value, found = decode_ext(raw, "param 1")
            self.assertIsNone(value, raw)
            self.assertEqual([(f.severity, f.code, f.where) for f in found], [("error", "bad-ext-value", "param 1")], raw)

    def test_charsets(self):
        value, found = decode_ext(b"ISO-8859-1''%a3%20rates", "p")
        self.assertEqual(value, "\xa3 rates")
        self.assertEqual([(f.severity, f.code) for f in found], [("warning", "non-utf8-charset")])
        self.assertEqual(decode_ext(b"iso-8859-1''a", "p")[0], "a")
        for raw in (b"windows-1252''a", b"{x}''a", b"latin1''a"):
            value, found = decode_ext(raw, "p")
            self.assertIsNone(value)
            self.assertEqual([(f.severity, f.code) for f in found], [("error", "unsupported-charset")])

    def test_ext_in_header(self):
        header = parse_header(b"attachment; filename*= UTF-8''%e2%82%ac%20rates; title*=UTF-8''%ff")
        self.assertTrue(header.ok)
        self.assertEqual([(p.form, p.value) for p in header.params], [("ext", "\u20ac rates"), ("ext", None)])
        self.assertEqual([(f.code, f.where) for f in header.findings], [("bad-ext-value", "param 2")])

    def test_quoted_ext_value(self):
        header = parse_header(b"attachment; filename*=\"UTF-8''x\"; title*=\"y\"")
        self.assertTrue(header.ok)
        self.assertEqual([(p.form, p.text, p.value) for p in header.params], [("ext", "UTF-8''x", None), ("ext", "y", None)])
        self.assertEqual([(f.severity, f.code) for f in header.findings], [("error", "quoted-ext-value")] * 2)


if __name__ == "__main__":
    unittest.main()
