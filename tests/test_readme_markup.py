"""Guard README GFM markup, links, dark-theme SVG geometry, and screenshots."""

import re
import unicodedata
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SVG_NS = {"svg": "http://www.w3.org/2000/svg"}
READMES = (("README.md", "zh", "星形"), ("README.en.md", "en", "star"))


def risky_strong_boundaries(source):
    problems, in_fence = [], False
    for number, line in enumerate(source.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in re.finditer(r"\*\*([^*\n]+)\*\*(\w)", line):
            if unicodedata.category(match[1][-1]).startswith("P"):
                problems.append(number)
    return problems


class ReadmeMarkupTests(unittest.TestCase):
    def test_risky_strong_boundaries_cases(self):
        cases = (
            ("- **内网互联：**AWG", [1]),
            ("- **统一管理：**部署向导", [1]),
            ("- **内网互联**：AWG", []),
            ("- **Private network:** AWG", []),
            ("**整句说明。**", []),
            ("在**自己电脑**上运行", []),
            ("```markdown\n**示例：**文字\n```", []),
        )
        for source, expected in cases:
            with self.subTest(source=source):
                self.assertEqual(risky_strong_boundaries(source), expected)

    def test_both_readmes_markup_links_and_assets(self):
        for image in ("docs/images/topology.png", "docs/images/console-desktop.png"):
            self.assertTrue((ROOT / image).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
        for legacy in ("docs/images/console-mobile.png", "docs/images/first-node-zh.svg",
                       "docs/images/first-node-en.svg"):
            self.assertFalse((ROOT / legacy).exists())
        self.assertIn("\n## Code signing policy\n", (ROOT / "README.en.md").read_text())
        for name, language, topology in READMES:
            with self.subTest(document=name):
                source = (ROOT / name).read_text()
                self.assertEqual(risky_strong_boundaries(source), [])
                # GFM autolinks can consume closing ** beside Chinese punctuation.
                self.assertNotRegex(source, r"\*\*https?://[^*\s]+\*\*")
                self.assertIn(topology, source.lower())
                for required in (f"](docs/images/network-map-{language}.svg)", 'src="web/static/moonsage/mark.svg"',
                                 "](docs/node-telemetry.md)", "<details>", "je00"):
                    self.assertIn(required, source)
                for forbidden in ("尚未真机核验", "Not Yet Hardware-Verified"):
                    self.assertNotIn(forbidden, source)
                for image in ("docs/images/topology.png", "docs/images/console-desktop.png"):
                    self.assertRegex(source, rf"!\[[^\]\n]+\]\({re.escape(image)}\)")
                targets = re.findall(r"\]\(([^)\s]+)\)", source) + re.findall(r'(?:href|src)="([^"]+)"', source)
                for target in targets:
                    path_only = "" if target.startswith(("http://", "https://", "mailto:", "#")) else target.split("#", 1)[0]
                    if path_only:
                        self.assertTrue((ROOT / path_only).exists(), f"{name}: missing {path_only}")

    def test_widescreen_dark_topology_svgs_accessibility_and_geometry(self):
        for _, language, _ in READMES:
            with self.subTest(language=language):
                raw = (ROOT / f"docs/images/network-map-{language}.svg").read_text()
                diagram = ET.fromstring(raw)
                self.assertEqual((diagram.attrib.get("role"), diagram.attrib.get("aria-labelledby")), ("img", "title desc"))
                for tag in ("title", "desc"):
                    element = diagram.find(f"svg:{tag}", SVG_NS)
                    self.assertTrue(element is not None and element.attrib.get("id") == tag and element.text.strip())
                description = diagram.find("svg:desc", SVG_NS).text
                self.assertTrue("VPS" in description and "P2P" in description)
                width, height = float(diagram.attrib["width"]), float(diagram.attrib["height"])
                self.assertEqual(diagram.attrib.get("viewBox"), f"0 0 {int(width)} {int(height)}")
                self.assertTrue(1.6 <= width / height <= 1.9 and 'fill="#101d27"' in raw and "#63bde7" in raw)
                for marker_id in ("arrow", "arrow-p2p"):
                    marker = diagram.find(f".//svg:marker[@id='{marker_id}']", SVG_NS)
                    self.assertEqual((marker.attrib.get("markerUnits"), marker.attrib.get("orient")),
                                     ("userSpaceOnUse", "auto-start-reverse"))
                    self.assertGreater(float(marker.attrib["markerWidth"]), 0)
                head_width = float(diagram.find(".//svg:marker[@id='arrow']", SVG_NS).attrib["markerWidth"])
                lines = diagram.findall("svg:path[@class='line']", SVG_NS)
                self.assertEqual((len(lines), sum("marker-start" in line.attrib for line in lines)), (6, 4))
                for line in lines:
                    match = re.fullmatch(r"M([\d.]+) ([\d.]+) ([HV])([\d.]+)", line.attrib["d"])
                    self.assertIsNotNone(match)
                    x, y, direction, end = match.groups()
                    length = abs(float(end) - float(x if direction == "H" else y))
                    heads = sum(key in line.attrib for key in ("marker-start", "marker-end"))
                    # Conservatively subtract marker boxes; keep >= 16 SVG units visible when scaled.
                    self.assertGreaterEqual(length - heads * head_width, 16)
                p2p_links = diagram.findall("svg:path[@class='p2p']", SVG_NS)
                self.assertGreaterEqual(len(p2p_links), 1)
                for link in p2p_links:
                    self.assertEqual((link.attrib.get("marker-start"), link.attrib.get("marker-end")),
                                     ("url(#arrow-p2p)", "url(#arrow-p2p)"))


if __name__ == "__main__":
    unittest.main()
