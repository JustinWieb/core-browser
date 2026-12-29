"""Turns the moving picture Chrome draws into H.264 video, so a change costs its own size and not the whole page's."""
from __future__ import annotations

from fractions import Fraction

import av

FIRST, NEXT = b"\x01", b"\x02"  # Before each piece. A piece that starts a new video needs nothing from before it. A JPEG starts with 0xff.
# Every piece can be shown as soon as it arrives: none waits for a later one. It looks 160 points up and down for what
# moved, so scrolled text is sent as moved and not as new. The colours are a JPEG's.
OPTIONS = {"preset": "superfast", "tune": "zerolatency", "crf": "19", "maxrate": "35M", "bufsize": "3M",
           "x264-params": "keyint=infinite:scenecut=0:ref=1:me=umh:merange=160:subme=2:fullrange=on:colormatrix=bt470bg:colorprim=bt709:transfer=iec61966-2-1"}


class Video:
    def __init__(self):
        self.reader, self.writer, self.count = av.CodecContext.create("mjpeg", "r"), None, 0

    def restart(self):
        self.writer = None

    def add(self, picture: bytes) -> bytes:
        [frame] = self.reader.decode(av.Packet(picture))
        width, height = frame.width & ~1, frame.height & ~1  # H.264 wants even sides.
        first = self.writer is None or (self.writer.width, self.writer.height) != (width, height)
        if first:
            self.writer = av.CodecContext.create("libx264", "w")
            self.writer.width, self.writer.height, self.writer.pix_fmt = width, height, "yuvj420p"
            self.writer.time_base, self.writer.options = Fraction(1, 30), OPTIONS
        frame = frame.reformat(width, height, "yuvj420p")
        frame.pict_type = 0  # A JPEG is a whole picture of its own, and the encoder would keep it one.
        frame.pts, frame.time_base, self.count = self.count, self.writer.time_base, self.count + 1
        return (FIRST if first else NEXT) + b"".join(bytes(packet) for packet in self.writer.encode(frame))
