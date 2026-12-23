# SPDX-License-Identifier: GPL-3.0-or-later
"""Raye's own words exist in Spanish, German, Brazilian Portuguese and
Italian, as well as French, and each translation keeps what the program
fills in.

For every French catalogue below, each language must have a catalogue
with the same messages, and every message must:
  - be translated (no empty msgstr, every plural form filled);
  - keep the same placeholders as the English (%1, %n, %s, {name}, <b>,
    \\n): a lost %1 shows a hole, an extra one shows "%2" to the user;
  - keep a keyboard accelerator (&) when the English has one;
  - not be left in English when the English is a sentence (three words
    or more). Short labels may legitimately read the same ("Bluetooth",
    "Start", "App", "OK").
A string missing from a catalogue still falls back to English at run
time (gettext does that); this file is what keeps that fallback rare.
"""
import re
from pathlib import Path

import unittest

ROOT = Path(__file__).resolve().parent.parent
LANGUAGES = ["es", "de", "pt_BR", "it", "hu", "ru", "uk"]
CATALOGUES = ["client/settings/po/fr/raye-account-pages.po"]

PLACEHOLDER = re.compile(r"%\d+|%n|%[sdi]|\{[A-Za-z_][A-Za-z0-9_]*\}|</?[A-Za-z][A-Za-z0-9]*[^>]*>")


def parse(path):
    entries, cur, field = [], None, None

    def flush():
        if cur and cur.get("id") is not None and not cur.get("obsolete"):
            entries.append(cur)

    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            flush()
            cur, field = None, None
            continue
        if cur is None:
            cur = {"ctxt": None, "id": None, "plural": None, "strs": {}, "obsolete": False}
        if line.startswith("#~"):
            cur["obsolete"] = True
            continue
        if line.startswith("#"):
            continue
        m = re.match(r'^(msgctxt|msgid_plural|msgid|msgstr(?:\[(\d+)\])?)\s+"(.*)"$', line)
        if m:
            kw, val = m.group(1), m.group(3)
            if kw.startswith("msgstr"):
                field = ("str", int(m.group(2) or 0))
                cur["strs"][field[1]] = val
            else:
                field = ({"msgctxt": "ctxt", "msgid": "id", "msgid_plural": "plural"}[kw],)
                cur[field[0]] = val
            continue
        if line.startswith('"') and field:
            val = line[1:-1]
            if field[0] == "str":
                cur["strs"][field[1]] += val
            else:
                cur[field[0]] += val
    flush()
    return [e for e in entries if e["id"] != ""]


def key(e):
    return (e["ctxt"], e["id"], e["plural"])


def placeholders(text):
    # line breaks count too: the PO escapes are read one by one, so the
    # "\\n" of DOMAIN\\name is a backslash and an n, not a line break
    breaks = [r"\n"] * re.findall(r"\\(.)", text).count("n")
    return sorted(PLACEHOLDER.findall(text) + breaks)


def accelerators(text):
    return len(re.findall(r"&(?![&\s;]|[a-z]+;)", text.replace("&&", "")))


def check(fr, lang):
    fr_path = ROOT / fr
    path = fr_path.parent.parent / lang / fr_path.name
    if not path.is_file():
        return [f"{path.relative_to(ROOT)} does not exist"]
    want = {key(e): e for e in parse(fr_path)}
    have = {key(e): e for e in parse(path)}
    problems = []
    for k in want:
        if k not in have:
            problems.append(f"missing: {k[1]!r}")
            continue
        e = have[k]
        forms = [e["strs"].get(i, "") for i in range(2 if k[2] is not None else 1)]
        for n, text in enumerate(forms):
            source = k[1] if (k[2] is None or n == 0) else k[2]
            if not text:
                problems.append(f"empty: {k[1]!r}")
                continue
            if k[2] is None and placeholders(text) != placeholders(source):
                problems.append(f"placeholders {placeholders(source)} -> {placeholders(text)}: {k[1]!r}")
            if k[2] is not None:
                # a plural form may drop %n/%1 in its singular reading; never invent one
                extra = set(placeholders(text)) - set(placeholders(k[1]) + placeholders(k[2]))
                if extra:
                    problems.append(f"invented {sorted(extra)}: {k[1]!r}")
            if accelerators(source) and not accelerators(text):
                problems.append(f"lost accelerator: {k[1]!r} -> {text!r}")
            # a city is a name, and many read the same in every language
            proper = k[0] is not None and re.search(r"\bcity\b", k[0])
            if text == source and not proper and len(re.findall(r"[A-Za-z]{2,}", source.replace("&", ""))) >= 3:
                problems.append(f"left in English: {source!r}")
    return [f"{path.relative_to(ROOT)}: {p}" for p in problems]


class Languages(unittest.TestCase):
    def test_there_are_catalogues(self):
        self.assertTrue(CATALOGUES, "no French catalogue found: the paths above are stale")

    def test_every_language_is_complete_and_keeps_placeholders(self):
        for fr in CATALOGUES:
            for lang in LANGUAGES:
                with self.subTest(catalogue=fr, language=lang):
                    problems = check(fr, lang)
                    self.assertEqual(problems[:40], [], f"{len(problems)} problem(s)")


if __name__ == "__main__":
    unittest.main()
