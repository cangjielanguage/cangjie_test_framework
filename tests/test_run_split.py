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
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zlib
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

    def run_split_cli(self, count, part=None):
        """Invoke main.py --split [and --run_split] without prior cleanup."""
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

    def split_cases(self, count, part=None):
        for path in self.suite.glob("testlist_*"):
            path.unlink()
        self.run_split_cli(count, part)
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

    def test_nine_parts_stay_consistent_when_shards_exceed_cases(self):
        # Hash sharding allows empty shards: 7 cases in 9 parts leave at
        # least two parts empty. Empty parts must still produce their files
        # (header-only testlist, case_count 0 manifest) so that file
        # presence never lies about a shard, and --run_split A/9 must
        # select exactly the same-numbered --split testlist, empty or not.
        lists = self.split_cases(9)
        manifests = {}
        for index in range(1, 10):
            self.assertTrue(
                (self.suite / f"testlist_{index}").exists(),
                f"shard {index} must write its testlist even when empty",
            )
            manifests[index] = json.loads(
                (self.suite / f"testlist_{index}_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(index, manifests[index]["shard"])
            self.assertEqual(9, manifests[index]["num_shards"])
            self.assertTrue(manifests[index]["suite_root"].endswith("suite"))
            self.assertTrue(manifests[index]["algorithm"])
            self.assertEqual(lists[index], manifests[index]["cases"])
        self.assertEqual(7, sum(m["case_count"] for m in manifests.values()))
        self.assert_matching_parts(9)

    def test_stale_artifacts_from_previous_runs_are_cleaned(self):
        # Without cleanup, rerunning --split with a smaller shard count
        # would leave stale testlist_N / manifest files behind that no
        # longer match what --run_split executes.
        self.run_split_cli(4)
        self.assertTrue((self.suite / "testlist_4_manifest.json").exists())
        self.run_split_cli(2)
        self.assertFalse((self.suite / "testlist_3").exists(),
                         "artifacts of the earlier 4-way run must be removed")
        self.assertFalse((self.suite / "testlist_4").exists())
        self.assertFalse((self.suite / "testlist_3_manifest.json").exists())
        self.assertFalse((self.suite / "testlist_4_manifest.json").exists())
        self.assertTrue((self.suite / "testlist_1").exists())
        self.assertTrue((self.suite / "testlist_2_manifest.json").exists())

    def test_membership_survives_suite_changes(self):
        # The core property of hash sharding: adding or removing a case must
        # not move any other case between shards — only the changed case's
        # own membership may differ.
        before = self.split_cases(3)
        (self.suite / "case0.cj").write_text("// EXEC: echo selected\n", encoding="utf-8")
        (self.suite / "case4.cj").unlink()
        after = self.split_cases(3)
        for index in range(1, 8):
            name = f"case{index}.cj"
            if index == 4:
                self.assertNotIn(name, after[1] + after[2] + after[3])
                continue
            homes = [shard for shard in range(1, 4) if name in before[shard]]
            self.assertEqual(1, len(homes), f"{name} was not in exactly one shard before the change")
            for shard in range(1, 4):
                if shard == homes[0]:
                    self.assertIn(name, after[shard], f"{name} left its shard after the change")
                else:
                    self.assertNotIn(name, after[shard], f"{name} moved into shard {shard} after the change")
        self.assertEqual(
            1, sum(1 for shard in range(1, 4) if "case0.cj" in after[shard]),
            "the added case must land in exactly one shard",
        )
        # The manifests must tell the same story: field sanity plus the
        # add/remove visibility that cross-run reconciliation relies on.
        manifests = {
            index: json.loads(
                (self.suite / f"testlist_{index}_manifest.json").read_text(encoding="utf-8"))
            for index in range(1, 4)
        }
        for index, manifest in manifests.items():
            self.assertTrue(manifest["suite_root"].endswith("suite"))
            self.assertTrue(manifest["algorithm"])
            self.assertEqual(3, manifest["num_shards"])
            self.assertEqual(index, manifest["shard"])
            self.assertEqual(len(manifest["cases"]), manifest["case_count"])
            self.assertEqual(after[index], manifest["cases"])
        self.assertNotIn(
            "case4.cj", manifests[1]["cases"] + manifests[2]["cases"] + manifests[3]["cases"],
            "the removed case must be gone from every manifest",
        )
        self.assertEqual(
            1, sum(1 for m in manifests.values() if "case0.cj" in m["cases"]),
            "the added case must appear in exactly one manifest",
        )

    def test_membership_follows_crc32_key_contract(self):
        # Pin the sharding key contract: the key is the suite-relative path
        # with posix separators, hashed with zlib.crc32 mod <num>. Changing
        # the key or the hash silently reshuffles every CI shard, so any such
        # change must fail here first.
        lists = self.split_cases(3)
        for index in range(1, 8):
            name = f"case{index}.cj"
            expected_shard = zlib.crc32(name.encode("utf-8")) % 3 + 1
            self.assertIn(
                name, lists[expected_shard],
                f"{name} must hash to shard {expected_shard} of 3",
            )


if __name__ == "__main__":
    unittest.main()
