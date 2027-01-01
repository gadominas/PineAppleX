"""Offline tests for the menu with branches."""
import importlib.util
import json
import os
import shutil
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "menu_patch", os.path.join(os.path.dirname(os.path.abspath(__file__)), "menu/menu_patch.py"))
menu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(menu)


class MenuTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder)
        self.root, self.rom = os.path.join(self.folder, "root"), os.path.join(self.folder, "rom")
        # Small files with only the texts that the patch looks for.
        for base in (self.root, self.rom):
            for name, changes in menu.CHANGES.items():
                self.save(os.path.join(base, name), b"start\n" + b"\n".join(old for old, _ in changes) + b"end\n")
        self.info = os.path.join(self.root, "modules/Demo/module.info")
        self.save(self.info, b'{"title": "D\xc3\xa9mo", "version": "1.0"}')

    def save(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as target:
            target.write(data)

    def files(self, base):
        return {name: menu.read(os.path.join(base, name)) for name in menu.CHANGES}

    def test_install_twice_then_remove(self):
        menu.install(self.root, self.rom)
        first = self.files(self.root)
        self.assertNotEqual(first, self.files(self.rom))
        menu.install(self.root, self.rom)
        self.assertEqual(self.files(self.root), first)
        menu.remove(self.root, self.rom)
        self.assertEqual(self.files(self.root), self.files(self.rom))

    def test_unknown_files_are_not_changed(self):
        self.save(os.path.join(self.root, "index.html"), b"changed by a different tool")
        before = self.files(self.root)
        self.assertRaises(SystemExit, menu.install, self.root, self.rom)
        self.assertRaises(SystemExit, menu.remove, self.root, self.rom)
        self.assertEqual(self.files(self.root), before)

    def test_category(self):
        menu.set_category("Demo", " Audit / Web/ ", self.root)
        self.assertEqual(json.loads(menu.read(self.info).decode()),
                         {"title": "D\u00e9mo", "version": "1.0", "category": "Audit/Web"})
        self.assertEqual(menu.categories(self.root), [("Demo", "Audit/Web")])
        menu.set_category("Demo", "", self.root)
        self.assertEqual(menu.categories(self.root), [("Demo", "-")])
        self.assertRaises(SystemExit, menu.set_category, "Missing", "A", self.root)


if __name__ == "__main__":
    unittest.main()
