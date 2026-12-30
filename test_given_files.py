"""A file named on the command line that cannot be read stops the run. Left out quietly, what it asks for would not
be checked, and the result would look the same as if it had been."""

import sys
from pathlib import Path

import pytest

import cli
import traceability

DEMO = Path(__file__).resolve().parent / "examples" / "audit-demo"
REQUIREMENTS = (DEMO / "requirements.md").read_text(encoding="utf-8")
LINK = "links:\n  - {id: REQ-1, routes: [GET /api/orders], confirmed: true}\n"


@pytest.fixture
def run(monkeypatch, capsys):
    """run(*arguments) → exit code and everything that was printed."""
    def go(*arguments):
        monkeypatch.setattr(sys, "argv", ["cli.py", *map(str, arguments)])
        code = 0
        try:
            cli.main()
        except SystemExit as end:
            code = end.code or 0
        said = capsys.readouterr()
        return code, said.out + said.err

    monkeypatch.setenv("AI_AGENT_TELEMETRY", "false")
    monkeypatch.setenv("ATA_MODEL_URL", "http://127.0.0.1:9/v1")          # nothing answers there, and nothing should ask
    return go


@pytest.fixture
def requirements(tmp_path):
    path = tmp_path / "requirements.md"
    path.write_text(REQUIREMENTS, encoding="utf-8")
    return path


COMMANDS = [
    ("audit", ["-r"], "requirements"), ("audit", ["-r", "@requirements", "--links"], "links"), ("audit", ["-p"], "permissions"),
    ("full-report", ["-r"], "requirements"), ("full-report", ["-r", "@requirements", "--links"], "links"),
    ("full-report", ["-p"], "permissions"),
    ("agent", ["-r"], "requirements"), ("agent", ["-r", "@requirements", "--links"], "links"), ("agent", ["-p"], "permissions"),
    ("agent", ["--journeys"], "journeys"), ("agent", ["--sign-in"], "sign-in"),
    ("automate", ["--journeys"], "journeys"), ("automate", ["--sign-in"], "sign-in"), ("link", ["-r"], "requirements"),
]


@pytest.mark.parametrize("command, options, kind", COMMANDS)
def test_a_file_that_is_no_utf_8_text_or_is_not_there_stops_the_run(run, requirements, tmp_path, command, options, kind):
    options = [requirements if x == "@requirements" else x for x in options]
    more = ["-o", tmp_path / "suite"] if command == "automate" else ["-o", tmp_path / "links.yaml"] if command == "link" else []
    latin = tmp_path / "latin.txt"
    latin.write_bytes("für das Team\n".encode("cp1252"))
    for path, reason in ((latin, "latin.txt is not saved as UTF-8 text (see byte 2)"), (tmp_path / "none.txt", "none.txt")):
        code, said = run(command, DEMO, *more, *options, path)
        assert code == 2 and f"❌ Cannot read {kind} file: " in said and reason in said, said


def test_the_other_commands_that_are_given_a_file(run, requirements, tmp_path):
    latin = tmp_path / "latin.txt"
    latin.write_bytes("für das Team\n".encode("cp1252"))
    for arguments, reason in (
            (["journey", latin, "--url", "http://127.0.0.1:9"], "Cannot read journeys file"),
            (["permissions", "--tests", latin], "Cannot read permissions file"),
            (["trace", latin, DEMO / "tests"], "Cannot read requirements file"),
            (["audit", DEMO, "--baseline", latin], "Cannot use the baseline"),
            (["automate", DEMO, "-o", tmp_path / "suite", "--spec", latin], "The API spec cannot be used: cannot read"),
            (["automate", DEMO, "-o", tmp_path / "suite", "--spec", requirements], "is not an API spec")):
        code, said = run(*arguments)
        assert code == 2 and reason in said, (arguments, said)
    assert not (tmp_path / "suite").exists()


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16"])
def test_a_file_saved_by_a_windows_program_is_read(run, requirements, tmp_path, encoding):
    other, links = tmp_path / "windows.md", tmp_path / "links.yaml"
    other.write_bytes(REQUIREMENTS.replace("\n", "\r\n").encode(encoding))
    links.write_bytes(LINK.replace("\n", "\r\n").encode(encoding))
    assert run("audit", DEMO, "-r", other) == run("audit", DEMO, "-r", requirements)
    assert run("audit", DEMO, "-r", other, "--links", links)[0] == 1


@pytest.mark.parametrize("text, reason", [
    (LINK + "  - {id: REQ-2, routes: [GET /about\n", "the links file is not valid YAML"),
    ("routes: []\n", "the links file has no `links` list"),
    (LINK + "  - {routes: [GET /about]}\n", "an entry without an id was skipped"),
    (LINK + "  - {id: REQ-2, checks: [sign-inn]}\n", "REQ-2: unknown check(s) sign-inn"),
    (LINK + "  - {id: REQ-2, routes: GET /about}\n", "REQ-2: `routes` must be a list of texts"),
    (LINK + "  - {id: REQ-2, routes: [GET /about, 7]}\n", "REQ-2: `routes` must be a list of texts"),
    (LINK + "  - {id: REQ-2, checks: {a: b}}\n", "REQ-2: `checks` must be a list of texts"),
    (LINK + "  - {id: REQ-1, routes: [GET /about], confirmed: true}\n", "REQ-1 is listed twice"),
])
@pytest.mark.parametrize("command", ["audit", "agent"])
def test_a_links_file_with_a_mistake_is_refused(run, requirements, tmp_path, command, text, reason):
    links = tmp_path / "links.yaml"
    links.write_text(text, encoding="utf-8")
    code, said = run(command, DEMO, "-r", requirements, "--links", links)
    assert code == 2 and f"❌ The links file cannot be used: {reason}" in said, said


def test_links_nobody_confirmed_or_nobody_asks_for_are_named(run, requirements, tmp_path):
    links = tmp_path / "links.yaml"
    links.write_text(LINK + "  - {id: REQ-2, routes: [GET /about]}\n  - {id: REQ-77, routes: [GET /about], confirmed: true}\n",
                     encoding="utf-8")
    _, said = run("audit", DEMO, "-r", requirements, "--links", links)
    assert "Links file: 1 proposed link(s) are not confirmed and were not used." in said
    assert "Links file: REQ-77 is confirmed there, and the requirements file does not have it." in said


def test_a_test_file_that_cannot_be_read_is_named(run, tmp_path):
    tests, asked = tmp_path / "tests", tmp_path / "asked.md"
    tests.mkdir()
    asked.write_text("REQ-1 A user can sign in.\n", encoding="utf-8")
    (tests / "test_a.py").write_bytes(b'\xef\xbb\xbfdef test_a():\n    """Covers: REQ-1"""\n    assert True\n')
    assert run("trace", asked, tests)[0] == 0, "Python reads a file with this mark, and so does the audit"

    (tests / "test_b.py").write_text("def test_b(:\n", encoding="utf-8")
    (tests / "test_c.py").write_bytes("# für\n".encode("cp1252"))
    code, said = run("trace", asked, tests)
    assert code == 3 and "## Test files that could not be read" in said
    assert f"- `{tests / 'test_b.py'}`: a mistake in line 1" in said and f"- `{tests / 'test_c.py'}`: it is not text" in said
    report = traceability.trace(traceability.extract_requirements("REQ-1 A user can sign in."), [str(tests)])
    assert len(report.unread) == 2 and report.ok

    for command in ("full-report", "agent"):
        code, said = run(command, DEMO, "-r", asked, "--tests", tests)
        assert f"Tests against requirements: `{tests / 'test_b.py'}`: a mistake in line 1" in said
