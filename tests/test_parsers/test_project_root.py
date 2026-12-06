"""The shared ancestor walk Devin and OpenCode use for project layers."""

from __future__ import annotations

from pathlib import Path

from tools.parsers import devin_config, opencode_config
from tools.parsers.project_root import layers_until_marker


def test_the_chain_stops_at_the_first_marker_and_keeps_nearer_directories(tmp_path):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    app = root / "packages" / "app"
    app.mkdir(parents=True)

    assert layers_until_marker(app, (".git",)) == [
        app.resolve(),
        (root / "packages").resolve(),
        root.resolve(),
    ]


def test_a_nearer_marker_hides_a_farther_one(tmp_path):
    outer = tmp_path / "outer"
    (outer / ".git").mkdir(parents=True)
    inner = outer / "inner"
    (inner / ".jj").mkdir(parents=True)
    app = inner / "app"
    app.mkdir()

    assert layers_until_marker(app, (".git", ".jj")) == [app.resolve(), inner.resolve()]


def test_a_marker_file_stops_the_walk(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".git").write_text("gitdir: /elsewhere\n", encoding="utf-8")
    app = root / "app"
    app.mkdir()

    assert layers_until_marker(app, (".git",)) == [app.resolve(), root.resolve()]


def test_no_marker_returns_only_the_resolved_start(tmp_path):
    start = tmp_path / "loose" / "dir"
    start.mkdir(parents=True)

    assert layers_until_marker(start, (".openaca-not-a-root",)) == [start.resolve()]


def test_a_relative_start_resolves_before_the_walk(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    app = root / "app"
    app.mkdir()
    monkeypatch.chdir(app)

    assert layers_until_marker(Path("."), (".git",)) == [app.resolve(), root.resolve()]


def test_devin_stops_at_jj_and_opencode_continues_to_git(tmp_path):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    nested = root / "nested"
    (nested / ".jj").mkdir(parents=True)
    app = nested / "app"
    app.mkdir()

    assert devin_config.project_layers(app) == [app.resolve(), nested.resolve()]
    assert opencode_config.project_layers(app) == [
        app.resolve(),
        nested.resolve(),
        root.resolve(),
    ]
