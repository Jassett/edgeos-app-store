#!/usr/bin/env python3
"""Rebuild the standalone terminal engine from the included sources."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tarfile
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
REV = '018e1edf67a093f8ac48e57591eb934e9bc01b26'
GAME = '0.13.0'


def fetch(path, url, expected):
    if not path.exists():
        part = path.with_suffix(path.suffix + '.part')
        sp.run(['curl', '--fail', '--location', '--proto', '=https', '--proto-redir', '=https',
                '--max-time', '180', '--silent', '--show-error', '-o', part, url], check=True)
        part.replace(path)
    with path.open('rb') as src:
        if hashlib.file_digest(src, 'sha256').hexdigest() != expected:
            raise ValueError(f'Unexpected checksum for {path.name}')
    return path


def adapt(src):
    """Retain doom-cli's game, quadrant renderer and key events. Hook our TTY adapter."""
    text = (src / 'doomgeneric_cli.c').read_text()
    for symbol in ('DG_Init', 'DG_SetWindowTitle', 'DG_DrawFrame', 'DG_GetTicksMs',
                   'doomcli_read_input', 'main'):
        text, count = re.subn(r'^(void|int|uint32_t) ' + symbol + r'\(',
                              r'\1 stock_' + symbol + '(', text, flags=re.M)
        if count != 1:
            raise ValueError(f'Upstream entry point changed: {symbol}')
    # Keep upstream grouping and glyph selection, send only changed cells.
    a = text.index('static void draw_quadrant()')
    b = text.index('static void draw_sextant_bw()', a)
    draw = text[a:b]
    start = draw.index('            if (index == 0) {')
    end = draw.index('            top += 2;', start)
    draw = (draw[:start] + '            emit_cell(x/2, y/2, index, fg_red, fg_green, fg_blue, '
            'bg_red, bg_green, bg_blue);\n' + draw[end:])
    if draw.count('output_newline();') != 1:
        raise ValueError('Upstream row layout changed')
    text = text[:a] + draw.replace('output_newline();', '') + text[b:]
    notice = '// Modified 2026-12-30 by UniFi App Store. Adapt input and display for a remote terminal.\n'
    (src / 'upstream_cli.inc').write_text(notice + text)


def build(cache, out, host=False, data=False):
    cache.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    code = HERE/'upstream.tar.xz'
    if hashlib.sha256(code.read_bytes()).hexdigest() != 'af183f2de84b5021650f75187755f800df2d069d4503eb666814efc2337b027d':
        raise ValueError('Source archive checksum mismatch')
    if data:
        data = fetch(cache/'freedoom.zip', f'https://github.com/freedoom/freedoom/releases/download/v{GAME}/freedoom-{GAME}.zip',
                     '3f9b264f3e3ce503b4fb7f6bdcb1f419d93c7b546f4df3e874dd878db9688f59')
        with zipfile.ZipFile(data) as z:
            for name in ('freedoom1.wad', 'COPYING.txt', 'CREDITS.txt', 'CREDITS-MUSIC.txt'):
                target = 'phase1.wad' if name == 'freedoom1.wad' else name
                with z.open(f'freedoom-{GAME}/'+name) as src, (out/target).open('wb') as dst:
                    shutil.copyfileobj(src, dst)
    with tempfile.TemporaryDirectory() as work:
        with tarfile.open(code) as tar:
            tar.extractall(work, filter='data')
        root = Path(work)/('doom-cli-'+REV)
        if (root/'LICENSE').read_bytes() != (HERE/'LICENSE').read_bytes():
            raise ValueError('Unexpected license')
        src = root/'doomgeneric'
        adapt(src)
        objects = re.search(r'^SRC_DOOM = (.+)$', (src/'Makefile.cli').read_text(), re.M)[1].split()
        if 'doomgeneric_cli.o' not in objects or not all(re.fullmatch(r'[a-z0-9_]+\.o', s) for s in objects):
            raise ValueError('Unexpected source list')
        files = [s[:-1]+'c' for s in objects if s != 'doomgeneric_cli.o']
        cc = ['cc'] if host else [os.environ.get('ZIG', 'zig'), 'cc', '-target', 'aarch64-linux-musl', '-static', '-s']
        sp.run([*cc, '-I.', '-O2', '-fwrapv', '-fno-strict-aliasing', '-std=gnu11', '-D_GNU_SOURCE',
                '-DDOOMGENERIC_RESX=320', '-DDOOMGENERIC_RESY=200', '-DDISABLE_ZENITY', '-DDOOM_CLI',
                *files, HERE/'engine/display.c', '-lm', '-o', out/'engine'], cwd=src, check=True)
    print('Built terminal engine in', out)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--cache', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--host', action='store_true')
    p.add_argument('--data', action='store_true', help='Download verified free game data for local tests')
    a = p.parse_args()
    build(a.cache.resolve(), a.out.resolve(), a.host, a.data)
