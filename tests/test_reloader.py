"""The dev auto-reloader watches source files, not the settings file LDE writes itself."""

import os

import server


def test_saving_settings_does_not_look_like_a_source_change(tmp_path, monkeypatch):
    monkeypatch.setattr(server, 'SERVE_DIR', str(tmp_path))
    for name in ('server.py', 'package.json', '.settings.json'):
        (tmp_path / name).write_text('{}')
    assert {os.path.basename(p) for p in server._collect_mtimes()} == {'server.py', 'package.json'}
