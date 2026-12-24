"""Validate that the built Activity matches its source files."""
from pathlib import Path
import hashlib
import json

SOURCES = ('index.html', 'main.js', 'solo.js', 'extra_solo.js', 'style.css', 'package.json', 'build-stamp.mjs')


def verify_build(root: Path) -> None:
    root = Path(root)
    dist = root / 'dist'
    try:
        if not (dist / 'index.html').is_file() or not (dist / 'assets').is_dir():
            raise ValueError('missing files')
        stamp = json.loads((dist / 'build-info.json').read_text(encoding='utf-8'))
        expected = {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in SOURCES}
        if stamp != expected:
            raise ValueError('source mismatch')
        if not any((dist / 'assets').glob('*.js')):
            raise ValueError('missing JavaScript bundle')
    except (OSError, ValueError, TypeError) as exc:
        raise RuntimeError('Activity frontend missing, incomplete or outdated. Run build_activity.cmd (or npm install and npm run build in activity/) again.') from exc
