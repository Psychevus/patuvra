"""s3sign.py: the two forms of AWS's Signature Version 4, against the vectors of its documentation."""
import datetime as dt
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import s3sign  # noqa: E402

KEY = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
THEN = dt.datetime(2013, 5, 24, tzinfo=dt.timezone.utc)
AT = "https://examplebucket.s3.amazonaws.com"


def signature(h: dict) -> str:
    return h["Authorization"].rpartition("=")[2]


class Documentation(unittest.TestCase):
    """docs.aws.amazon.com, "Signature Calculations for the Authorization Header" and "Authenticating Requests: Using Query Parameters"."""

    def test_an_object_put_with_a_name_that_has_to_be_written_another_way(self):
        h = s3sign.headers("PUT", f"{AT}/test$file.text", KEY, b"Welcome to Amazon S3.", THEN, "us-east-1",
                           extra={"date": "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY"})
        self.assertEqual(signature(h), "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd")

    def test_a_list_and_a_question_without_a_value(self):
        self.assertEqual(signature(s3sign.headers("GET", f"{AT}/?max-keys=2&prefix=J", KEY, b"", THEN, "us-east-1")),
                         "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")
        self.assertEqual(signature(s3sign.headers("GET", f"{AT}/?lifecycle", KEY, b"", THEN, "us-east-1")),
                         "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543")

    def test_an_address_that_may_be_given_away(self):
        self.assertEqual(s3sign.link("GET", f"{AT}/test.txt", KEY, 86400, THEN, "us-east-1"),
                         f"{AT}/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"
                         "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host"
                         "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404")


    def test_a_header_is_signed_by_its_name_in_small_letters(self):
        a, b = ({"Content-MD5": "x=="}, {"content-md5": "x=="})
        self.assertEqual(*(s3sign.headers("PUT", f"{AT}/?cors", KEY, b"1", THEN, "us-east-1", extra=x) for x in (a, b)))


class Names(unittest.TestCase):
    def test_a_name_that_is_written_the_right_way_already_is_not_written_so_twice(self):
        """Up to 0.27 "a%20b" was signed as "a%2520b": every key with a space, a plus or a letter outside ASCII was refused."""
        for plain, written in (("/b/a b", "/b/a%20b"), ("/b/پ", "/b/%D9%BE"), ("/b/a+b=c", "/b/a%2Bb%3Dc"), ("/b/50%25", "/b/50%25")):
            with self.subTest(plain):
                self.assertEqual(s3sign._path(plain), written)
                self.assertEqual(s3sign._path(written), written)

    def test_bytes_that_are_no_text(self):
        self.assertEqual(s3sign._path("/b/%FF%FE"), "/b/%FF%FE")


if __name__ == "__main__":
    unittest.main()
