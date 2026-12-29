"""The list of dangerous calls: what counts, and what only looks like it."""

import pytest

from mcp_evidence.scanner import scan_source

IMPORTS = """
import asyncio, anyio, functools, io, os, shutil, sqlite3, httpx, requests, subprocess, nbformat
import numpy as np, pandas as pd, soundfile as sf
from openpyxl import load_workbook, Workbook
from PIL import Image
def load(p):
    return open(p)
"""


def rules(body):
    source = IMPORTS + "@server.tool()\nasync def t(x: str):\n" + "".join(f"    {line}\n" for line in body.splitlines())
    return [r.rule for r in scan_source(source) if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "body, rule",
    [
        ("load_workbook(x)", "file-path"),
        ("load_workbook(filename=x)", "file-path"),
        ("book = load_workbook('a')\nbook.save(x)", "file-path"),
        ("book = Workbook()\nbook.save(x)", "file-path"),
        ("with Image.open('a') as image:\n    image.save(x)", "file-path"),
        ("sf.write(x, data, rate)", "file-path"),
        ("shutil.copy(x, 'b')", "file-path"),
        ("shutil.copy('a', x)", "file-path"),
        ("shutil.move(src='a', dst=x)", "file-path"),
        ("os.replace('a', x)", "file-path"),
        ("sqlite3.connect(x)", "file-path"),
        ("np.load(x)", "file-path"),
        ("pd.read_csv(x)", "file-path"),
        ("frame.to_csv(x)", "file-path"),
        ("nbformat.write(book, x)", "file-path"),
        ("open(*[x])", "file-path"),
        ("open(**{'file': x})", "file-path"),
        ("shutil.copy(*[x, 'b'])", "file-path"),
        ("requests.request('GET', x)", "url-fetch"),
        ("httpx.stream('GET', url=x)", "url-fetch"),
        ("client = httpx.AsyncClient()\nawait client.request('GET', x)", "url-fetch"),
        ("await asyncio.create_subprocess_shell(cmd=x)", "shell-command"),
        # In another thread
        ("await asyncio.to_thread(open, x)", "file-path"),
        ("await asyncio.to_thread(load, x)", "file-path"),
        ("await asyncio.to_thread(functools.partial(load, x))", "file-path"),
        ("await asyncio.to_thread(lambda: open(x))", "file-path"),
        ("await anyio.to_thread.run_sync(load, x)", "file-path"),
        ("loop = asyncio.get_running_loop()\nawait loop.run_in_executor(None, load, x)", "file-path"),
        ("p = await asyncio.to_thread(os.path.join, 'a', x)\nopen(p)", "file-path"),
    ],
)
def test_reported_once(body, rule):
    assert rules(body) == [rule]


@pytest.mark.parametrize(
    "body",
    [
        "load_workbook('a', data_only=x)",
        "sf.write('a', x, rate)",
        "requests.request(x, 'https://api.example.com/')",
        "requests.get('https://api.example.com/', **{'params': x})",
        "nbformat.write(x, 'a')",
        "editor.save(x)",
        "load_workbook(io.BytesIO(x))",
        "pd.read_csv(io.StringIO(x))",
    ],
)
def test_not_reported(body):
    assert rules(body) == []


@pytest.mark.parametrize(
    "body",
    [
        "with open(x) as f:\n    nbformat.read(f)",
        "with open(x) as f:\n    nbformat.write(book, f)",
        "f = open(x)\nsf.read(f)",
        "with (ROOT / x).open() as f:\n    pd.read_csv(f)",
        "fd = os.open(x, 0)\nsf.SoundFile(fd)",
    ],
)
def test_using_an_open_file_is_not_a_second_finding(body):
    assert rules(body) == ["file-path"]


def test_the_name_of_an_open_file_is_still_a_path():
    assert rules("f = open(x)\nopen(f.name + '.bak')") == ["file-path"] * 2
