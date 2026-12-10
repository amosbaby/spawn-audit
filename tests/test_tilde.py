import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import sa  # noqa: E402

H = "/Users/bob"


class TildeTest(unittest.TestCase):
    def test_path(self):
        self.assertEqual(sa.tilde(H + "/.zshrc", H), "~/.zshrc")
        self.assertEqual(sa.tilde(H, H), "~")
        self.assertEqual(sa.tilde("/etc/zshrc", H), "/etc/zshrc")

    def test_a_longer_name_with_the_same_start_is_not_the_home_directory(self):
        self.assertEqual(sa.tilde("/Users/bobby/x", H), "/Users/bobby/x")
        self.assertEqual(sa.tilde(H + "x/.zshrc", H), H + "x/.zshrc")

    def test_trailing_slash_on_home_and_empty_values(self):
        self.assertEqual(sa.tilde(H + "/a", H + "/"), "~/a")
        self.assertEqual(sa.tilde(H + "/", H), "~/")
        self.assertIsNone(sa.tilde(None, H))
        self.assertEqual(sa.tilde("", H), "")

    def test_the_default_home_is_the_current_users(self):
        home = os.path.expanduser("~")
        self.assertEqual(sa.tilde(os.path.join(home, "x"), None), "~/x")

    def test_text(self):
        self.assertEqual(sa.tilde_text("%s/a and %s" % (H, H), H), "~/a and ~")
        self.assertEqual(sa.tilde_text("PATH=%s/bin:%s:/usr/bin" % (H, H), H), "PATH=~/bin:~:/usr/bin")
        self.assertEqual(sa.tilde_text("(%s)" % H, H), "(~)")
        self.assertEqual(sa.tilde_text("在 %s 里" % H, H), "在 ~ 里")

    def test_text_leaves_a_longer_name_alone(self):
        self.assertEqual(sa.tilde_text("/Users/bobby/x and " + H + "/y", H), "/Users/bobby/x and ~/y")
        self.assertEqual(sa.tilde_text(H + "-old/z", H), H + "-old/z")

    def test_text_empty_and_none(self):
        self.assertIsNone(sa.tilde_text(None, H))
        self.assertEqual(sa.tilde_text("", H), "")
        self.assertEqual(sa.tilde_text("no home here", H), "no home here")

    def test_a_home_of_just_slash_changes_nothing(self):
        self.assertEqual(sa.tilde("/usr/x", "/"), "/usr/x")
        self.assertEqual(sa.tilde_text("/usr/x", "/"), "/usr/x")


if __name__ == "__main__":
    unittest.main()
