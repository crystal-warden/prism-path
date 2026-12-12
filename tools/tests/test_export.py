# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The product tree is what the research repository makes, and it passes the checks the product ships.
Research only: the export is held back from the tree this tests."""
import subprocess
import sys

import pytest

from tools import check_boundary, export_clean, export_word_scan, fixture_sync, provenance


@pytest.fixture(scope="module")
def exported(tmp_path_factory):
    out = tmp_path_factory.mktemp("export")
    # the working tree is what is under test, so it need not be committed; the commit named is HEAD's
    subprocess.run([sys.executable, str(export_clean.ROOT / "tools" / "export_clean.py"), "--out", str(out), "--allow-dirty"],
                   check=True, capture_output=True)
    return out


def test_no_held_path_is_in_the_export(exported):
    held = [path for path in provenance.tree.tracked_paths(exported) if not export_clean.is_included(path)
            and path not in {"README.md", "PROVENANCE.md", "SHA256SUMS", "pyproject.toml", "MANIFEST.in",
                             "docs/DICTIONARY.md", ".github/workflows/ci.yml", ".github/workflows/publish.yml",
                             ".github/workflows/publish-crates.yml"}]
    assert held == []


def test_the_export_is_not_edited_and_names_a_commit(exported):
    assert provenance.check_hashes(exported) == []


def test_the_export_has_no_dangling_link_and_carries_what_features_need(exported):
    assert check_boundary.check_repository(exported) == []


def test_the_export_carries_its_crate_fixtures_byte_identical(exported):
    assert fixture_sync.check(exported) == []


def test_the_overlay_replaces_research_files_and_nothing_else_is_rewritten(exported):
    overlaid = {path for path, _ in export_clean.overlay_files()} | {"README.md", ".github/workflows/publish.yml", ".github/workflows/publish-crates.yml"}
    for path in provenance.tree.tracked_paths(exported):
        if path in overlaid or path in ("PROVENANCE.md", "SHA256SUMS"):
            continue
        assert (exported / path).read_bytes() == (export_clean.ROOT / path).read_bytes(), path


def test_the_version_is_research_s_and_publish_is_carried(exported):
    import re
    version = re.search(r'^version = "([^"]*)"', (export_clean.ROOT / "pyproject.toml").read_text(), re.M).group(1)
    assert f'version = "{version}"' in (exported / "pyproject.toml").read_text()
    assert (exported / ".github" / "workflows" / "publish.yml").read_bytes() == (export_clean.ROOT / "tools" / "mirror_publish.yml").read_bytes()


def test_the_crates_publish_workflow_is_carried_gated_and_pinned(exported):
    import re
    text = (exported / ".github" / "workflows" / "publish-crates.yml").read_text()
    assert text.encode() == (export_clean.ROOT / "tools" / "mirror_crates_publish.yml").read_bytes()
    assert re.search(r"^on:\n  workflow_dispatch:\n\npermissions:", text, re.M)   # by hand only, nothing else triggers it
    assert "environment: crates-io" in text and "id-token: write" in text
    uses = re.findall(r"uses: (\S+)", text)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses
    order = re.search(r"CRATES: (.+)", text).group(1).split()
    assert order == ["prismpath-rs", "prismpath-telemetry-rs", "prismpath-hotswap-rs", "prismpath-preflight"]


def test_bytecode_beside_an_overlay_file_is_not_exported(tmp_path, monkeypatch):
    overlay = tmp_path / export_clean.OVERLAY_DIR / "tools"
    (overlay / "__pycache__").mkdir(parents=True)
    (overlay / "kept.py").write_text("# kept\n")
    (overlay / "__pycache__" / "kept.cpython-312.pyc").write_bytes(b"bytecode")
    (overlay / "stray.pyc").write_bytes(b"bytecode")
    monkeypatch.setattr(export_clean, "ROOT", tmp_path)
    assert [path for path, _ in export_clean.overlay_files()] == ["tools/kept.py"]


def test_a_new_file_under_an_included_prefix_fails_the_export_until_it_is_listed(tmp_path):
    tracked = export_clean.tracked_files()
    assert export_clean.unlisted(tracked) == []                      # today's tree is fully listed
    new = "docs/design/a-new-research-note.md"
    assert export_clean.unlisted(tracked + [new]) == [new]
    assert export_clean.unlisted(tracked + [new], export_clean.read_manifest() | {new}) == []
    held = ["docs/research/new.md", "tools/arith_lint_new.py", "tools/export_manifest.txt"]
    assert export_clean.unlisted(tracked + [p for p in held if p != "tools/arith_lint_new.py"]) == []


def test_the_export_script_names_an_unlisted_file_and_writes_nothing(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    for name in ("export_clean.py", "export_word_scan.py", "export_word_scan_allowlist.txt", "provenance.py", "tree.py",
                 "export_manifest.txt", "__init__.py"):
        src = export_clean.ROOT / "tools" / name
        if src.exists():
            (repo / "tools" / name).write_bytes(src.read_bytes())
    (repo / "docs" / "design").mkdir(parents=True)
    (repo / "docs" / "design" / "unlisted.md").write_text("research\n")
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)
    git("init", "-q")
    git("add", "-A")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x")
    out = tmp_path / "out"
    run = subprocess.run([sys.executable, str(repo / "tools" / "export_clean.py"), "--out", str(out)], capture_output=True, text=True)
    assert run.returncode != 0
    assert "docs/design/unlisted.md" in run.stderr and "export_manifest.txt" in run.stderr
    assert not out.exists()


CRATES_YML = export_clean.ROOT / "tools" / "mirror_crates_publish.yml"


def _already_published_check(tmp_path, code):
    """Run the workflow's check step with curl and cargo stubbed, the index answering `code` ("000" is a network error)."""
    import re
    step = re.search(r"Require that no crate version is already on crates\.io\n\s+run: \|\n((?:          .*\n)+)", CRATES_YML.read_text()).group(1)
    stubs = tmp_path / "bin"
    stubs.mkdir(exist_ok=True)
    (stubs / "curl").write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && f=$2; shift; done\n: > "$f"\necho -n "$CODE"\n')
    (stubs / "cargo").write_text('#!/bin/sh\necho \'{"packages":[{"name":"prismpath-rs","version":"1.0.0"},{"name":"prismpath-telemetry-rs","version":"1.0.0"},'
                                 '{"name":"prismpath-hotswap-rs","version":"1.0.0"},{"name":"prismpath-preflight","version":"1.0.0"}]}\'\n')
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    env = {"PATH": f"{stubs}:/usr/bin:/bin", "CODE": code, "CRATES": "prismpath-rs prismpath-telemetry-rs"}
    return subprocess.run(["bash", "-c", step], cwd=tmp_path, env=env, capture_output=True, text=True)


def test_only_a_404_from_the_crates_index_means_not_published(tmp_path):
    assert _already_published_check(tmp_path, "404").returncode == 0
    for code in ("429", "500", "503", "000"):
        run = _already_published_check(tmp_path, code)
        assert run.returncode != 0 and f"answered {code}" in run.stderr, code



def test_case_099_no_package_and_no_export_holds_the_dev_build_marker(exported, tmp_path):
    """case_099: D2, D4. The marker is ignored and not tracked, the export tree lacks it, and with the marker
    written in a checkout neither a wheel built straight from that checkout nor its sdist holds it. The
    checkout is a copy of the tracked tree, so the real one is never made a dev build by a test."""
    import shutil
    import tarfile
    import zipfile
    from prismpath.distribution import devbuild
    root = export_clean.ROOT
    git = lambda *a: subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True)
    assert devbuild.MARKER not in git("ls-files").stdout.split("\n")
    assert git("check-ignore", "-q", devbuild.MARKER).returncode == 0
    assert not (exported / devbuild.MARKER).exists()
    pytest.importorskip("build")
    checkout = tmp_path / "checkout"
    for rel in git("ls-files", "-z").stdout.split("\0"):
        if rel and (root / rel).is_file():
            (checkout / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, checkout / rel)
    (checkout / devbuild.MARKER).write_text("dev\n")
    assert devbuild.is_dev_build(checkout / "prismpath")
    out = tmp_path / "dist"
    for kind in ("--wheel", "--sdist"):
        subprocess.run([sys.executable, "-m", "build", "--no-isolation", kind, "--outdir", str(out), str(checkout)],
                       check=True, capture_output=True)
    (sdist,), (wheel,) = out.glob("*.tar.gz"), out.glob("*.whl")
    with tarfile.open(sdist) as archive:
        sdist_names = archive.getnames()
    with zipfile.ZipFile(wheel) as archive:
        wheel_names = archive.namelist()
    assert "prismpath/distribution/devbuild.py" in wheel_names and any(n.endswith("/pyproject.toml") for n in sdist_names)
    assert not [name for name in sdist_names + wheel_names if name.endswith(devbuild.MARKER)]


# ------------------------------------------------------------------ the word scan
# The words below are built from parts so this file is not itself a hit when a scan reads it.
PLANTED_WORD = "journey" + "man"
EMPTY_ALLOWLIST = ""


def _gzip_of(text):
    import gzip
    return gzip.compress(text.encode())


def test_a_planted_word_in_a_text_file_fails_the_scan():
    problems = export_word_scan.findings({"docs/guides/note.md": f"see the {PLANTED_WORD} pack\n".encode()}, EMPTY_ALLOWLIST)
    assert problems == ["docs/guides/note.md: holds 'journeyman'"]


def test_a_planted_word_in_a_path_fails_the_scan():
    problems = export_word_scan.findings({f"docs/{PLANTED_WORD}.md": b"clean\n"}, EMPTY_ALLOWLIST)
    assert problems == [f"docs/{PLANTED_WORD}.md: holds 'journeyman' (the path)"]


def test_a_planted_word_inside_a_gzip_fixture_fails_the_scan():
    fixture = _gzip_of(f"a log line from {PLANTED_WORD}\n")
    assert PLANTED_WORD.encode() not in fixture    # the compressed bytes alone hide it, which is the reason for the scan
    problems = export_word_scan.findings({"prismpath/tests/fixtures/trace.bin": fixture}, EMPTY_ALLOWLIST)
    assert problems == ["prismpath/tests/fixtures/trace.bin: holds 'journeyman'"]


def test_a_planted_word_inside_a_zip_or_tar_or_nested_archive_fails_the_scan():
    import io
    import tarfile
    import zipfile
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("inner/readme.txt", f"from {PLANTED_WORD}\n")
    tarred = io.BytesIO()
    with tarfile.open(fileobj=tarred, mode="w") as archive:
        info = tarfile.TarInfo("inner/notes.txt")
        payload = f"from {PLANTED_WORD}\n".encode()
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    import gzip
    nested = gzip.compress(tarred.getvalue())    # a tar inside a gzip
    for name, data in (("a.zip", zipped.getvalue()), ("b.tar", tarred.getvalue()), ("c.tar.gz", nested)):
        problems = export_word_scan.findings({name: data}, EMPTY_ALLOWLIST)
        assert len(problems) == 1 and problems[0].startswith(f"{name}: holds 'journeyman' (") and problems[0].endswith(".txt)"), name


def test_a_planted_word_in_the_printable_strings_of_a_binary_file_fails_the_scan():
    binary = b"\x00\x01\x02" * 40 + f"/home/{'cw' + 'admin'}/key".encode() + b"\xff\x00" * 10
    labels = {problem.split("'")[1] for problem in export_word_scan.findings({"tools/blob.bin": binary}, EMPTY_ALLOWLIST)}
    assert labels == {"home-path", "cwadmin"}


def test_a_damaged_gzip_file_is_a_finding_and_not_a_skip():
    damaged = _gzip_of("x" * 100)[:-12]
    problems = export_word_scan.findings({"tools/damaged.gz": damaged}, EMPTY_ALLOWLIST)
    assert len(problems) == 1 and "unreadable-archive" in problems[0]


def test_an_allowlisted_hit_passes_and_a_stale_line_fails():
    contents = {"docs/guides/note.md": f"see the {PLANTED_WORD} pack\n".encode()}
    allowed = f"docs/guides/note.md | journeyman | a test of the scan itself\n"
    assert export_word_scan.findings(contents, allowed) == []
    stale = allowed + "docs/guides/gone.md | journeyman | the word was removed\n"
    assert export_word_scan.findings(contents, stale) == [
        f"{export_word_scan.ALLOWLIST_PATH}: stale line `docs/guides/gone.md | journeyman` matches nothing"]
    assert export_word_scan.findings({"docs/guides/note.md": b"clean\n"}, allowed) != []


def test_a_malformed_or_unknown_allowlist_line_is_an_error():
    for line in ("only | two\n", "a.md | journeyman |\n", "a.md | not-a-word | reason\n"):
        with pytest.raises(ValueError):
            export_word_scan.parse_allowlist(line)


def test_the_machine_and_private_shapes_are_matched_without_naming_a_private_value():
    sample = "ssh a@192.168.7.9 and 100.90.1.2 and /Users/someone and B-0123 and the owner" + "'s ruling"
    labels = export_word_scan.words_in(sample)
    assert {"private-address", "users-path", "backlog-id", "the-owner"} <= labels
    assert export_word_scan.words_in("the owner of a zone signs; 8.8.8.8; contextcloud; /home") == set()


def test_the_real_export_passes_the_word_scan(exported):
    # The generated records are left out as the export leaves them out: SHA256SUMS lists every path, so it
    # repeats each word a path holds, and the paths are scanned already.
    contents = {path: (exported / path).read_bytes() for path in provenance.tree.tracked_paths(exported)
                if path not in export_clean.GENERATED}
    assert export_word_scan.check(contents, export_clean.ROOT) == []


def test_the_export_script_refuses_to_write_a_tree_that_holds_a_planted_word(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    for name in ("export_clean.py", "export_word_scan.py", "export_word_scan_allowlist.txt", "provenance.py", "tree.py", "__init__.py"):
        (repo / "tools" / name).write_bytes((export_clean.ROOT / "tools" / name).read_bytes())
    for name in ("mirror_readme.md", "mirror_publish.yml", "mirror_crates_publish.yml"):
        (repo / "tools" / name).write_text("stub\n")
    (repo / "tools" / "mirror").mkdir()
    (repo / "tools" / "mirror" / "pyproject.toml").write_text('version = "0"\n')
    (repo / "pyproject.toml").write_text('version = "0"\n')
    (repo / "docs" / "guides").mkdir(parents=True)
    (repo / "docs" / "guides" / "leak.md").write_text(f"from {PLANTED_WORD}\n")
    (repo / "tools" / "export_manifest.txt").write_text("docs/guides/leak.md\ntools/__init__.py\ntools/provenance.py\ntools/tree.py\n")
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)
    git("init", "-q")
    git("add", "-A")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x")
    out = tmp_path / "out"
    run = subprocess.run([sys.executable, str(repo / "tools" / "export_clean.py"), "--out", str(out)], capture_output=True, text=True)
    assert run.returncode != 0 and "docs/guides/leak.md: holds 'journeyman'" in run.stderr
    assert not out.exists()
