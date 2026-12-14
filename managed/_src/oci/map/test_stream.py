"""Focus safety checks for the stream fragment, independent of a live profile."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, call


def require(value, message):
    if not value:
        raise RuntimeError(message)


class WindowRecovery(unittest.TestCase):
    def setUp(self):
        self.clock = Mock()
        fragment = runpy.run_path(str(Path(__file__).with_name("stream.py")),
                                  init_globals={"require": require, "time": self.clock})
        surface = fragment["Surface"]
        self.s = surface.__new__(surface)
        self.s.display = 12
        self.s.window = 34
        self.s.previous = b"last valid frame"
        self.s.lost_since = None
        self.s.auto_attempted = False
        self.s.focused = Mock(return_value=False)
        self.x = Mock()
        for name in ("raise_main", "set_focus", "sync", "read", "click", "move", "key"):
            setattr(self.s, name, getattr(self.x, name))

    def test_only_one_restore_per_loss(self):
        self.clock.monotonic.side_effect = [1, 1.2, 1.4, 3]
        for _ in range(2):
            self.assertFalse(self.s.frame())
        self.assertEqual(self.x.mock_calls, [])
        self.assertEqual(self.s.previous, b"last valid frame")
        for _ in range(2):
            self.assertFalse(self.s.frame())
        self.assertEqual(self.x.mock_calls, [
            call.raise_main(12, 34), call.set_focus(12, 34, 2, 0), call.sync(12, 0)])
        self.assertEqual(self.s.previous, b"")

    def test_restore_has_no_caller_supplied_window(self):
        with self.assertRaises(RuntimeError):
            self.s.event(["restore", 35])
        self.assertEqual(self.x.mock_calls, [])
        self.s.event(["restore"])
        self.x.raise_main.assert_called_once_with(12, 34)
        self.x.set_focus.assert_called_once_with(12, 34, 2, 0)
        self.assertEqual(self.s.previous, b"")

    def test_unfocused_does_not_type_or_click(self):
        self.s.event(["key", 38, 0])
        for action in (0, 1, 4, 5):
            self.s.event(["pointer", 100, 200, action])
        self.assertEqual(self.x.mock_calls, [])
        self.s.event(["pointer", 100, 200, -1])
        self.assertEqual(self.x.mock_calls, [call.click(12, 1, 0, 0), call.sync(12, 0)])
        self.s.focused.return_value = True
        self.s.event(["pointer", 100, 200, 1])
        self.x.move.assert_called_once_with(12, 0, 100, 200, 0)
        self.x.click.assert_called_with(12, 1, 1, 0)


if __name__ == "__main__":
    unittest.main()
