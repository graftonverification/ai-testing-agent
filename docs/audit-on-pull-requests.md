# Running the audit on every pull request

The audit reads source only. It needs no model, no API key, no running application and no
secrets, so it is safe to run on pull requests from forks.

The idea: audit the main branch to get a baseline, audit the pull request, and report only
the difference.

## GitHub Actions example

This is an example to copy into the repository you want audited, as
`.github/workflows/audit.yml`. It has not been run in a real repository yet; treat it as a
starting point. Change `APP_DIR` to the folder that holds your application.

```yaml
name: Application audit
on: pull_request
permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    env:
      APP_DIR: .
      AI_AGENT_TELEMETRY: "false"   # the tool's anonymous usage statistics, off in CI
    steps:
      - uses: actions/checkout@v4
        with:
          path: change
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
      - uses: actions/checkout@v4
        with:
          repository: graftonverification/ai-testing-agent
          path: tool
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install pyyaml
      - name: Audit the base branch
        run: python tool/cli.py audit "base/$APP_DIR" --save baseline.json || true
      - name: Audit the change
        run: |
          python tool/cli.py audit "change/$APP_DIR" --baseline baseline.json --output audit.md
      - name: Show the result
        if: always()
        run: cat audit.md >> "$GITHUB_STEP_SUMMARY"
```

What it does:

- The base audit is allowed to fail (`|| true`): the main branch may have known problems, or
  a file that cannot be read.
- The second audit fails the job when the pull request adds something that is wrong now
  (exit code 1). New "likely" and "unclear" items are shown but do not fail it.
- It also fails when something that was examined before could not be examined this time (exit
  code 3): a Python file with a syntax error, a broken API spec, a Python file or an API spec
  that is now larger than 1 MB, a file nobody may open, a layer that was there before and is
  not found now, a requirement or permission rule that was taken out, or a folder without any
  file it can read. The findings from
  there are gone too, and that does not mean they are fixed. If the change is intended, for
  example the frontend moved to another repository, a person can merge it: the next baseline
  is made without that part.
- It fails in the same way when a finding may only be out of sight, not repaired. That is so when
  the audit sees less than before of what the finding was about, and there is a trace of it:
  - the same address or the same SQL still stands in the source, for example in a constant or a
    script, and the audit does not see what uses it;
  - the same code now asks for an address or runs a statement that is written somewhere else;
  - a request no longer shows which fields it sends;
  - the route still names the table, but none of its questions to the database can be read any
    more, for example after a change to a library this audit does not know.

  The report says where to look. If it is a repair, a person can merge it.
- Code that only moved is neither new nor fixed: a file with another name, a statement in
  another file, an API spec split into several files. If a finding was about two fields and one
  was repaired, what is left of it is not new either.
- The other way round it fails too: a file that could not be read before can be read now, and
  something in it is wrong. Nobody can say whether this change added it.
- The result appears on the run's summary page.

## Add your requirements and permissions

If the repository has a requirements file and a permissions table, pass them to both
audits so they are compared as well. If only the first audit gets them, its findings from them
are not called fixed, and the second ends with exit code 3:

```bash
python tool/cli.py audit "$APP_DIR" -r docs/requirements.md -p permissions.yaml --baseline baseline.json
```

## What a pass means

The change added no finding that is wrong now, and the audit could read everything it read
before. It does not mean the application is right: the audit reads declarations and data
access, not all of a handler's logic, and it does not run anything.

What the audit could not read before the change either is named in the report and does not
fail it. When fewer routes, calls, spec operations or tables were found than before, the
report gives both numbers, because code the audit no longer understands looks like code that
was removed. JavaScript, TypeScript and SQL are read as text: a syntax error in them is not
noticed, and those two numbers may be the only sign of it. The same goes for a file that was
moved to a folder the audit does not read, such as `vendor`: its findings count as fixed.

Some repairs end with exit code 3 as well, because the audit cannot see that they are repairs:

- a route that moved to an Express router with an address of its own (`app.use('/shop', router)`);
  the two parts of the address are not put together, so it looks like another route;
- a request that now goes through a function of your own that does not show what it sends;
- data that is now read through a library whose questions to the database the audit cannot read.
  It reads SQL texts, Prisma, SQLAlchemy and SQLModel.

The other way round, a route or a request that disappeared without leaving a trace counts as
fixed. A pull request can take a page away on purpose, and the audit cannot tell the difference.

With `--save` in the same command, the new baseline is not written if something that was
examined before could not be examined now. Otherwise the same gap would pass the next time.
