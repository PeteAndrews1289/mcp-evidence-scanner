"""Input in one field of an object does not mean input in every field. Those are reported with low confidence, never hidden."""

import pytest

from mcp_evidence.scanner import scan_source

TOP = "import os, copy\nfrom pathlib import Path\n"
TOOL = "\n@server.tool()\ndef t(x: str):\n    "
WRITER = (
    "class W:\n    def __init__(self, topic, out='out.txt'):\n        self.topic = topic\n        self.out = out\n"
    "    def save(self):\n        open(self.out, 'w')\n"
)


def confidence(classes, body):
    found = [r for r in scan_source(TOP + classes + TOOL + body) if r.kind == "vulnerability"]
    assert found, "the finding must stay visible"
    return {r.confidence for r in found}


@pytest.mark.parametrize(
    "classes, body",
    [
        (WRITER, "W(x).save()"),
        (WRITER, "w = W(x)\n    w.save()"),
        (WRITER, "w = W(x)\n    open(w.out)"),
        (WRITER + "def helper(p):\n    open(p)\n", "helper(W(x).out)"),
        (WRITER + "def helper(p):\n    open(p)\n", "w = W(x)\n    helper(w.out)"),
        (WRITER, "w = W(x, 'other.txt')\n    w.save()"),
        (WRITER.replace("self.out = out", "self.out: str = out"), "W(x).save()"),
        (WRITER.replace("self.out = out", "self.dir = 'a'\n        self.out = self.dir + '/b'"), "W(x).save()"),
        (WRITER + "def make(t) -> W:\n    w = W(t)\n    return w\n", "make(x).save()"),
        (WRITER + "def make(t) -> W:\n    w = W(t)\n    return w\n", "w = make(x)\n    open(w.out)"),
    ],
)
def test_a_field_that_got_no_input_is_low(classes, body):
    assert confidence(classes, body) == {"low"}


def test_it_says_why():
    report = next(r for r in scan_source(TOP + WRITER + TOOL + "W(x).save()") if r.kind == "vulnerability")
    assert "not into self.out" in report.why


@pytest.mark.parametrize(
    "classes, body",
    [
        (WRITER, "W('a', x).save()"),
        (WRITER, "W(x, x).save()"),
        (WRITER, "W(x, 'dir/' + x).save()"),
        (WRITER, "w = W(x)\n    w.out = x\n    w.save()"),
        (WRITER, "w = W(x)\n    setattr(w, 'out', x)\n    w.save()"),
        (WRITER, "w = W(x)\n    if x:\n        w = W('a', x)\n    w.save()"),
        (WRITER, "open(os.path.join(W(x).out, x))"),
        # Set by another method, or in a way we do not follow.
        (WRITER + "    def move(self, p):\n        self.out = p\n", "w = W(x)\n    w.move(x)\n    w.save()"),
        (WRITER + "    def move(self, p):\n        self.__dict__['out'] = p\n", "w = W(x)\n    w.move(x)\n    w.save()"),
        (WRITER + "    def __setattr__(self, k, v):\n        pass\n", "W(x).save()"),
        (WRITER.replace("self.out = out", "self.out = self.make()") + "    def make(self):\n        return self.topic\n", "W(x).save()"),
        (WRITER.replace("self.out = out", "p = self.make()\n        self.out = p") + "    def make(self):\n        return self.topic\n", "W(x).save()"),
        (WRITER.replace("self.out = out", "self.out = self.topic"), "W(x).save()"),
        (WRITER.replace("self.out = out", "self.out: str = topic"), "W(x).save()"),
        (WRITER.replace("self.out = out", "self.out = out\n        if topic:\n            self.out = topic"), "W(x).save()"),
        (WRITER.replace("self.out = out", "self.out = out\n        self.out += topic"), "W(x).save()"),
        (WRITER.replace("self.out = out", "a, self.out = 1, topic"), "W(x).save()"),
        # The contents change later.
        (
            "class W:\n    def __init__(self, t):\n        self.t = t\n        self.out = []\n"
            "    def add(self, p):\n        self.out.append(p)\n    def save(self):\n        open(self.out[0])\n",
            "w = W(x)\n    w.add(x)\n    w.save()",
        ),
        (
            "class W:\n    def __init__(self, t):\n        items = []\n        self.t = t\n        self.out = items\n"
            "        items.append(t)\n    def save(self):\n        open(self.out[0])\n",
            "W(x).save()",
        ),
        # Set by a class it inherits from.
        ("class B:\n    def __init__(self, p):\n        self.out = p\n" + WRITER.replace("class W", "class W(B)").replace(
            "self.out = out", "self.out = out\n        super().__init__(topic)"), "W(x).save()"),
        # A property is code, not a value.
        ("class W:\n    def __init__(self, t):\n        self.t = t\n    @property\n    def out(self):\n        return self.t\n", "open(W(x).out)"),
        # A helper that returns an object, but not always one with a clean field.
        (WRITER + "def make(t) -> W:\n    if DEBUG:\n        return W('a', t)\n    return W(t)\n", "make(x).save()"),
        (WRITER + "def make(t) -> W:\n    w = W(t)\n    w.out = t\n    return w\n", "make(x).save()"),
        (WRITER + "def swap(w) -> W:\n    return W('a', w.topic)\n", "w = W(x)\n    swap(w).save()"),
        # Something else made from the object.
        (WRITER, "w = unknown(W(x))\n    open(w.out)"),
        (WRITER, "for w in W(x):\n        open(w.out)"),
    ],
)
def test_a_field_that_may_hold_input_stays_high(classes, body):
    assert "high" in confidence(classes, body)
