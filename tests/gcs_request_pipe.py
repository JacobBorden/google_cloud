"""Exercise the compiled helper using synthetic bytes, with no network access."""
import subprocess
import sys
import unittest
from urllib.parse import quote

EXE = sys.argv.pop(1)
TOKEN = b"synthetic.AZ09_-~+/=="
BUCKET = "sample-bucket"
OBJECT = "prefix/Δ+%2F &?#=café"
NAME = quote(OBJECT, safe="").encode("ascii")
GET = ("get", BUCKET, OBJECT)
PUT = ("put", BUCKET, OBJECT)
LIMIT = 16 * 1024 * 1024


def run(args, payload):
    return subprocess.run([EXE, *args], input=payload, capture_output=True, timeout=10)


class RequestTests(unittest.TestCase):
    def wire(self, args, body=b""):
        result = run(args, TOKEN + b"\n" + body)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, b"")
        return result.stdout

    def reject(self, args, payload=TOKEN + b"\n"):
        result = run(args, payload)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(TOKEN, result.stderr)
        self.assertNotIn(OBJECT.encode(), result.stderr)

    def test_download(self):
        self.assertEqual(self.wire(GET),
                         b"GET /storage/v1/b/sample-bucket/o/" + NAME + b"?alt=media HTTP/1.1\r\n"
                         b"Host: storage.googleapis.com\r\nAuthorization: Bearer " + TOKEN +
                         b"\r\nConnection: close\r\n\r\n")

    def test_metadata_and_generation_pinned_read(self):
        for args, query in ((("stat", BUCKET, OBJECT), b"fields=generation%2Csize%2Ccrc32c"),
                            ((*GET, "456"), b"alt=media&ifGenerationMatch=456")):
            with self.subTest(args=args):
                self.assertEqual(self.wire(args),
                                 b"GET /storage/v1/b/sample-bucket/o/" + NAME + b"?" + query +
                                 b" HTTP/1.1\r\nHost: storage.googleapis.com\r\n"
                                 b"Authorization: Bearer " + TOKEN + b"\r\nConnection: close\r\n\r\n")
        self.reject(("stat", BUCKET, OBJECT, "123"))
        self.reject(("stat", BUCKET, OBJECT), TOKEN + b"\nextra")

    def test_create_and_compare_exchange(self):
        for generation, body in (("0", b""), ("1234567890123456", b"abc\x00\r\n\xff"),
                                 ("9223372036854775807", b"xyz")):
            with self.subTest(generation=generation):
                wire = self.wire((*PUT, generation), body)
                self.assertEqual(wire,
                                 b"POST /upload/storage/v1/b/sample-bucket/o?uploadType=media&name=" +
                                 NAME + b"&ifGenerationMatch=" + generation.encode() +
                                 b"&fields=generation%2Csize%2Ccrc32c HTTP/1.1\r\n"
                                 b"Host: storage.googleapis.com\r\nAuthorization: Bearer " + TOKEN +
                                 b"\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                                 str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)

    def test_conditional_read_if_changed(self):
        for generation in ("1", "456", "9223372036854775807"):
            with self.subTest(generation=generation):
                self.assertEqual(
                    self.wire(("get-if-changed", BUCKET, OBJECT, generation)),
                    b"GET /storage/v1/b/sample-bucket/o/" + NAME +
                    b"?alt=media&ifGenerationNotMatch=" + generation.encode() +
                    b" HTTP/1.1\r\nHost: storage.googleapis.com\r\n"
                    b"Authorization: Bearer " + TOKEN + b"\r\nConnection: close\r\n\r\n",
                )
        self.reject(("get-if-changed", BUCKET, OBJECT))
        self.reject(("get-if-changed", BUCKET, OBJECT, "0"))
        self.reject(("get-if-changed", BUCKET, OBJECT, "456"), TOKEN + b"\nextra")

    def test_conditional_delete(self):
        for generation in ("1", "456", "9223372036854775807"):
            with self.subTest(generation=generation):
                self.assertEqual(
                    self.wire(("delete", BUCKET, OBJECT, generation)),
                    b"DELETE /storage/v1/b/sample-bucket/o/" + NAME +
                    b"?ifGenerationMatch=" + generation.encode() +
                    b" HTTP/1.1\r\nHost: storage.googleapis.com\r\n"
                    b"Authorization: Bearer " + TOKEN + b"\r\nConnection: close\r\n\r\n",
                )
        self.reject(("delete", BUCKET, OBJECT))
        self.reject(("delete", BUCKET, OBJECT, "0"))
        self.reject(("delete", BUCKET, OBJECT, "456"), TOKEN + b"\nextra")

    def test_invalid_generations(self):
        self.reject(PUT)
        for generation in ("", "+1", "-1", "-0", "01", " 1", "1 ", "1.2", "0&x=1",
                           "9223372036854775808", "9" * 80):
            with self.subTest(generation=generation):
                self.reject((*PUT, generation))
                self.reject((*GET, generation))
                self.reject(("get-if-changed", BUCKET, OBJECT, generation))
                self.reject(("delete", BUCKET, OBJECT, generation))

    def test_bad_arguments(self):
        self.reject(("delete", BUCKET, OBJECT))
        self.reject((*GET, "0"))
        for bucket in ("", "x", "BAD", "a..b", "x" * 64, "/my-bucket", "-abc", "abc."):
            self.reject(("get", bucket, OBJECT))
        for name in ("", ".", "..", ".well-known/acme-challenge/x", "x\n", "x\r", "é" * 513):
            self.reject(("get", BUCKET, name))
        self.assertIn(b"%C3%A9" * 512, self.wire(("get", BUCKET, "é" * 512)))

    def test_bad_input(self):
        for payload in (b"", b"\n", TOKEN, b"some token\n", b"=bad\n", b"a=b\n",
                        b"no\ttab\n", TOKEN + b"\r\n", TOKEN + b"\nextra", b"a" * 16385 + b"\n"):
            self.reject(GET, payload)
        self.assertIn(b"a" * 16384, run(GET, b"a" * 16384 + b"\n").stdout)

    def test_pipe_only(self):
        result = subprocess.run([EXE, *GET], stdin=subprocess.DEVNULL, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        result = subprocess.run([EXE, *GET], input=TOKEN + b"\n",
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(TOKEN, result.stderr)

    def test_bounded_media(self):
        body = b"\x00" * LIMIT
        wire = self.wire((*PUT, "0"), body)
        self.assertIn(b"Content-Length: 16777216\r\n", wire)
        self.assertTrue(wire.endswith(body))
        self.reject((*PUT, "0"), TOKEN + b"\n" + body + b"x")


if __name__ == "__main__":
    unittest.main()
