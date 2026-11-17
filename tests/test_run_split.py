#!/usr/bin/python3
# -*- coding:utf-8 -*-
#
# Copyright (c) [2020] Huawei Technologies Co.,Ltd.All rights reserved.
#
# OpenArkCompiler is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#
#     http://license.coscl.org.cn/MulanPSL2
#
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR
# FITNESS FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
#
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parent.parent


class RunSplitTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.suite = self.root / "suite"
        self.suite.mkdir()
        (self.suite / "test.cfg").write_text("[suffix]\ncj = //\n", encoding="utf-8")
        (self.suite / "testlist").write_text("[ALL-TEST-CASE]\n*.cj\n", encoding="utf-8")
        for index in range(1, 8):
            (self.suite / f"case{index}.cj").write_text("// EXEC: echo selected\n", encoding="utf-8")

    def split_cases(self, count, part=None):
        for path in self.suite.glob("testlist_*"):
            path.unlink()
        command = [
            sys.executable, str(REPOSITORY_ROOT / "main.py"),
            "--split", str(count), "--progress", "silent",
            "--temp_dir", str(self.root / "work"),
            "--log_dir", str(self.root / "logs"),
        ]
        if part is not None:
            command.extend(["--run_split", part])
        command.append(str(self.suite))
        environment = os.environ.copy()
        environment.pop("CHECK_LEVEL", None)
        result = subprocess.run(
            command, cwd=self.root, env=environment, capture_output=True,
            text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        return {
            index: (self.suite / f"testlist_{index}").read_text(encoding="utf-8").splitlines()[1:]
            if (self.suite / f"testlist_{index}").exists() else []
            for index in range(1, count + 1)
        }

    def assert_matching_parts(self, count):
        expected = self.split_cases(count)
        for part in range(1, count + 1):
            with self.subTest(part=part, total=count):
                actual = self.split_cases(1, f"{part}/{count}")[1]
                self.assertEqual(expected[part], actual)

    def test_three_parts_match_generated_testlists(self):
        self.assert_matching_parts(3)

    def test_four_parts_match_generated_testlists(self):
        self.assert_matching_parts(4)

    def test_two_parts_keep_the_existing_selection(self):
        self.assert_matching_parts(2)

    def test_one_part_includes_every_case(self):
        self.assert_matching_parts(1)

    def test_part_after_the_last_case_is_empty(self):
        self.assertEqual([], self.split_cases(1, "9/9")[1])


if __name__ == "__main__":
    unittest.main()
