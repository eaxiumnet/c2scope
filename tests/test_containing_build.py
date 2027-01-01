"""containing() follows the image it was given, not the ambient build.

A checker loads one c2 under C2_BUILD and restores the environment before it asks
which function an address belongs to. The sparse-index bounds have to be those of
that image's own .text, including for an address past the default build's .text.
15.00's frame fix (VA 0x5122acf0, base 0x51030000) is such an address.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
os.environ.pop("C2_BUILD", None)

import c2build  # noqa: E402
import c2trace  # noqa: E402


FIX = 0x5122ACF0
BASE = 0x51030000
TEXT_VSIZE = 0x2154BC


def _open(build):
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        return c2trace.Image("c2")
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old


def _have_sparse():
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = "15.00.30729.1"
    try:
        return os.path.isfile(c2build.orig_c2())
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old


@unittest.skipUnless(_have_sparse(), "15.00 c2.dll is not set up")
class ContainingBuildTests(unittest.TestCase):
    def test_sparse_image_covers_address_past_default_text(self):
        os.environ.pop("C2_BUILD", None)
        img = _open("15.00.30729.1")
        self.assertTrue(img.sparse)
        row = c2trace.containing(img, FIX)
        self.assertIsNotNone(row)
        self.assertEqual(row["flags"], "address")
        self.assertEqual(row["va"], FIX)
        self.assertEqual(row["symbol"], "%08x" % FIX)

    def test_real_row_wins_and_bounds_are_the_images(self):
        img = _open("15.00.30729.1")
        lo, hi = img.text_bounds
        self.assertEqual(lo, BASE + 0x1000)
        self.assertEqual(hi - lo, TEXT_VSIZE)
        self.assertLess(FIX, hi)
        self.assertIsNone(c2trace.containing(img, hi))
        self.assertIsNone(c2trace.containing(img, lo - 1))
        fn = next(r for r in img.rows if r["flags"] == "function" and r["size"] > 4)
        self.assertEqual(c2trace.containing(img, fn["va"])["symbol"], fn["symbol"])

    def test_loaded_image_keeps_its_text_after_the_build_is_restored(self):
        old = os.environ.get("C2_BUILD")
        os.environ["C2_BUILD"] = "15.00.30729.1"
        try:
            img = c2trace.Image("c2")
        finally:
            if old is None:
                os.environ.pop("C2_BUILD", None)
            else:
                os.environ["C2_BUILD"] = old
        self.assertIsNone(os.environ.get("C2_BUILD"))
        self.assertTrue(img.sparse)
        self.assertEqual(img.text_bounds, (BASE + 0x1000, BASE + 0x1000 + TEXT_VSIZE))
        self.assertIsNotNone(c2trace.containing(img, FIX))
        row = c2trace.containing(img, FIX)
        self.assertTrue(row.get("flags") == "address" or "MdmFixFrameAlignment" in row["symbol"])

    def test_full_index_does_not_invent_a_row(self):
        path = os.path.join(ROOT, "Bin", "c2.dll")
        if not os.path.isfile(path):
            self.skipTest("default Bin/c2.dll is not set up")
        img = _open("14.00")
        self.assertFalse(img.sparse)
        self.assertIsNone(img.text_bounds)
        self.assertIsNone(c2trace.containing(img, FIX))


if __name__ == "__main__":
    unittest.main()
