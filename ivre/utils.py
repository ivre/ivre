#! /usr/bin/env python

# This file is part of IVRE.
# Copyright 2011 - 2025 Pierre LALET <pierre@droids-corp.org>
#
# IVRE is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# IVRE is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public
# License for more details.
#
# You should have received a copy of the GNU General Public License
# along with IVRE. If not, see <http://www.gnu.org/licenses/>.


"""This sub-module contains functions that might be useful to any other
sub-module or script.

"""

from __future__ import annotations  # needed for flake8

import argparse
import ast
import base64
import bz2
import datetime
import functools
import gzip
import hashlib
import ipaddress
import logging
import math
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import warnings
from bisect import bisect_left
from collections.abc import Callable, Generator, Iterable
from io import BytesIO
from types import TracebackType
from typing import Any, AnyStr, BinaryIO, Type, TypeVar, cast
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import build_opener

try:
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from cryptography.utils import CryptographyDeprecationWarning
    from OpenSSL import crypto as osslc
except ImportError:
    USE_PYOPENSSL = False
else:
    USE_PYOPENSSL = True
    # ``X509.to_cryptography()`` (used in ``get_cert_info()`` below to
    # look up the SubjectAlternativeName extension; see the comment
    # there) re-parses the certificate through ``cryptography``'s own
    # strict ASN.1 parser, which emits this warning for *any*
    # certificate whose ``serialNumber`` is zero or negative -- a
    # violation of RFC 5280 that OpenSSL/pyOpenSSL, and real-world
    # (occasionally adversarial) certificates we must still be able to
    # ingest, do not enforce. ``cryptography`` has announced turning
    # this into a hard exception "in a future release" since its
    # 36.0.0 changelog (2021), reiterated for a 43.0.0 target in the
    # 42.0.0 changelog, without following through as of 49.0/50.0(dev):
    # as things stand this is only ever a warning. Depending on the
    # installed ``cryptography``/pyOpenSSL versions this warning can be
    # attributed to either library's own frame rather than to a fixed
    # module, so match on the message text only, and scope by
    # category so unrelated ``cryptography`` deprecations still
    # surface normally. If ``cryptography`` does turn this into an
    # exception one day, ``get_cert_info()``'s ``_get_san_via_openssl_cli()``
    # fallback keeps subjectAltName extraction correct; see
    # ``test_get_cert_info_san_survives_non_positive_serial`` in
    # ``tests/tests_no_backend.py``.
    warnings.filterwarnings(
        "ignore",
        message="^Parsed a serial number which wasn't positive",
        category=CryptographyDeprecationWarning,
    )
try:
    import PIL.Image  # type: ignore
    import PIL.ImageChops  # type: ignore
except ImportError:
    USE_PIL = False
else:
    USE_PIL = True
try:
    import bson
    from bson.regex import Regex as BsonRegex
except ImportError:
    USE_BSON = False
else:
    USE_BSON = True


from ivre import VERSION, config
from ivre.types import NmapProbe, NmapProbeRec, NmapServiceMatch, Record

# (1)
# http://docs.mongodb.org/manual/core/indexes/#index-behaviors-and-limitations
# (2) http://docs.mongodb.org/manual/reference/limits/#limit-index-size
# (1) says that "Index keys can be no larger than 1024 bytes. This
# includes the field value or values, the field name or names, and the
# namespace." On the other hand, (2) says that "Indexed items can be
# no larger than 1024 bytes. This value is the indexed content
# (i.e. the field value, or compound field value.)". From what we've
# seen, it seems that (1) is right.
MAXVALLEN = 1000


LOGGER = logging.getLogger("ivre")
LOGGER.setLevel(logging.DEBUG if config.DEBUG or config.DEBUG_DB else logging.INFO)


HEX = re.compile("^[a-f0-9]+$", re.IGNORECASE)


# IP address regexp, based on
# https://gist.github.com/dfee/6ed3a4b05cfe7a6faf40a2102408d5d8

# _IPV4SEG = r'(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])'
# _IPV4ADDR = r'(?:(?:%s\.){3,3}%s)' % (_IPV4SEG, _IPV4SEG)
# _IPV6SEG = r'(?:(?:[0-9a-fA-F]){1,4})'
# _IPV6GROUPS = (
#     r'(?:%s:){7,7}%s' % (_IPV6SEG, _IPV6SEG),
#     r'(?:%s:){1,7}:' % (_IPV6SEG, ),
#     r'(?:%s:){1,6}:%s' % (_IPV6SEG, _IPV6SEG),
#     r'(?:%s:){1,5}(?::%s){1,2}' % (_IPV6SEG, _IPV6SEG),
#     r'(?:%s:){1,4}(?::%s){1,3}' % (_IPV6SEG, _IPV6SEG),
#     r'(?:%s:){1,3}(?::%s){1,4}' % (_IPV6SEG, _IPV6SEG),
#     r'(?:%s:){1,2}(?::%s){1,5}' % (_IPV6SEG, _IPV6SEG),
#     r'%s:(?:(?::%s){1,6})' % (_IPV6SEG, _IPV6SEG),
#     r':(?:(?::%s){1,7}|:)' % (_IPV6SEG, ),
#     r'fe80:(?::%s){0,4}%%[0-9a-zA-Z]{1,}' % (_IPV6SEG, ),
#     r'::(?:ffff(?::0{1,4}){0,1}:){0,1}%s' % (_IPV4ADDR, ),
#     r'(?:%s:){1,4}:%s' % (_IPV6SEG, _IPV4ADDR),
# )
# _IPV6ADDR = '|'.join(
#     # Reverse rows for greedy match
#     '(?:%s)' % g for g in _IPV6GROUPS[::-1]
# )
# _IPADDR = '^(%s|%s)$' % (_IPV4ADDR, _IPV6ADDR)
# _NETMASK = r'(?:12[0-8]|1[0-1][0-9]|0?[0-9]{1,2})'
# _NETADDR = '^(%s|%s)/(%s|%s)$' % (_IPV4ADDR, _IPV6ADDR, _NETMASK, _IPV4ADDR)
IPADDR = re.compile(
    "^((?:(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|("
    "?:2[0-4]|1{0,1}[0-9]){0,1}[0-9]))|(?:(?:(?:(?:[0-9a-fA-F]){1,4}):){1,4}:("
    "?:(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?:2"
    "[0-4]|1{0,1}[0-9]){0,1}[0-9])))|(?:::(?:ffff(?::0{1,4}){0,1}:){0,1}(?:(?:"
    "(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?:2[0-4]"
    "|1{0,1}[0-9]){0,1}[0-9])))|(?:fe80:(?::(?:(?:[0-9a-fA-F]){1,4})){0,4}%[0-"
    "9a-zA-Z]{1,})|(?::(?:(?::(?:(?:[0-9a-fA-F]){1,4})){1,7}|:))|(?:(?:(?:[0-9"
    "a-fA-F]){1,4}):(?:(?::(?:(?:[0-9a-fA-F]){1,4})){1,6}))|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,2}(?::(?:(?:[0-9a-fA-F]){1,4})){1,5})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,3}(?::(?:(?:[0-9a-fA-F]){1,4})){1,4})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,4}(?::(?:(?:[0-9a-fA-F]){1,4})){1,3})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,5}(?::(?:(?:[0-9a-fA-F]){1,4})){1,2})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,6}:(?:(?:[0-9a-fA-F]){1,4}))|(?:(?:(?:(?:[0-9a-fA-F]){1,"
    "4}):){1,7}:)|(?:(?:(?:(?:[0-9a-fA-F]){1,4}):){7,7}(?:(?:[0-9a-fA-F]){1,4}"
    ")))$",
    re.I,
)
NETADDR = re.compile(
    "^((?:(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|("
    "?:2[0-4]|1{0,1}[0-9]){0,1}[0-9]))|(?:(?:(?:(?:[0-9a-fA-F]){1,4}):){1,4}:("
    "?:(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?:2"
    "[0-4]|1{0,1}[0-9]){0,1}[0-9])))|(?:::(?:ffff(?::0{1,4}){0,1}:){0,1}(?:(?:"
    "(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?:2[0-4]"
    "|1{0,1}[0-9]){0,1}[0-9])))|(?:fe80:(?::(?:(?:[0-9a-fA-F]){1,4})){0,4}%[0-"
    "9a-zA-Z]{1,})|(?::(?:(?::(?:(?:[0-9a-fA-F]){1,4})){1,7}|:))|(?:(?:(?:[0-9"
    "a-fA-F]){1,4}):(?:(?::(?:(?:[0-9a-fA-F]){1,4})){1,6}))|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,2}(?::(?:(?:[0-9a-fA-F]){1,4})){1,5})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,3}(?::(?:(?:[0-9a-fA-F]){1,4})){1,4})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,4}(?::(?:(?:[0-9a-fA-F]){1,4})){1,3})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,5}(?::(?:(?:[0-9a-fA-F]){1,4})){1,2})|(?:(?:(?:(?:[0-9a-"
    "fA-F]){1,4}):){1,6}:(?:(?:[0-9a-fA-F]){1,4}))|(?:(?:(?:(?:[0-9a-fA-F]){1,"
    "4}):){1,7}:)|(?:(?:(?:(?:[0-9a-fA-F]){1,4}):){7,7}(?:(?:[0-9a-fA-F]){1,4}"
    ")))/((?:12[0-8]|1[0-1][0-9]|0?[0-9]{1,2})|(?:(?:(?:25[0-5]|(?:2[0-4]|1{0,"
    "1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9]))"
    ")$",
    re.I,
)
IPV4ADDR = re.compile(
    "^(?:(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?"
    ":2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$",
    re.I,
)
MACADDR = re.compile("^(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}", re.I)
TORCERT_SUBJECT = re.compile("^commonName=www\\.[a-z2-7]{8,20}\\.(net|com)$", flags=0)
RAW_HTTP_HEADER = re.compile(
    b"^([!\\#\\$%\\&'\\*\\+\\-\\.\\^_`\\|\\~A-Z0-9]+):[ \\\t]*([^\\\r]*)"
    b"[ \\\t\\\r]*$",
    re.I,
)

NMAP_FINGERPRINT_IVRE_KEY = {
    "d": "service_devicetype",
    "h": "service_hostname",
    "i": "service_extrainfo",
    "o": "service_ostype",
    "p": "service_product",
    "v": "service_version",
    "cpe": "cpe",
}


class InvalidIPAddress(ValueError):

    def __init__(self, value: Any) -> None:
        self.value = value


class InvalidPort(ValueError):

    def __init__(self, value: Any) -> None:
        self.value = value


def parse_port(value: Any) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise InvalidPort(value) from exc
    if 0 <= port <= 65535:
        return port
    raise InvalidPort(value)


def is_valid_ip(ipstr: AnyStr) -> bool:
    """Return True iff `ipstr` is a valid IP address."""
    if isinstance(ipstr, bytes):
        data = ipstr.decode()
    else:
        data = ipstr
    try:
        socket.inet_aton(data)
    except socket.error:
        pass
    else:
        return True
    try:
        socket.inet_pton(socket.AF_INET6, data)
    except socket.error:
        return False
    return True


def ip2int(ipstr: AnyStr) -> int:
    """Converts the classical decimal, dot-separated, string
    representation of an IPv4 address, or the hexadecimal,
    colon-separated, string representation of an IPv6 address, to an
    integer.

    """
    if isinstance(ipstr, bytes):
        data = ipstr.decode()
    else:
        data = ipstr
    try:
        return cast(int, struct.unpack("!I", socket.inet_aton(data))[0])
    except socket.error:
        pass
    val1: int
    val2: int
    try:
        val1, val2 = cast(
            tuple[int, int],
            struct.unpack(
                "!QQ",
                socket.inet_pton(socket.AF_INET6, data),
            ),
        )
    except socket.error as exc:
        raise InvalidIPAddress(data) from exc
    return (val1 << 64) + val2


def force_ip2int(ipstr: AnyStr | int) -> int:
    """Same as ip2int(), but works when ipstr is already an int"""
    if isinstance(ipstr, (str, bytes)):
        return ip2int(ipstr)
    return ipstr


def int2ip(ipint: int) -> str:
    """Converts the integer representation of an IP address to its
    classical decimal, dot-separated (for IPv4) or hexadecimal,
    colon-separated (for IPv6) string representation.

    """
    try:
        return socket.inet_ntoa(struct.pack("!I", ipint))
    except struct.error:
        return socket.inet_ntop(
            socket.AF_INET6,
            struct.pack("!QQ", ipint >> 64, ipint & 0xFFFFFFFFFFFFFFFF),
        )


def int2ip6(ipint: int) -> str:
    """Converts the integer representation of an IPv6 address to its
    classical decimal, hexadecimal, colon-separated string
    representation.

    """
    return socket.inet_ntop(
        socket.AF_INET6,
        struct.pack("!QQ", ipint >> 64, ipint & 0xFFFFFFFFFFFFFFFF),
    )


def force_int2ip(ipint: int | str) -> str:
    """Same as int2ip(), but works when ipint is already a atring"""
    if isinstance(ipint, int):
        return int2ip(ipint)
    return ipint


def ip2bin(ipval: AnyStr | int) -> bytes:
    """Attempts to convert any IP address representation (both IPv4 and
    IPv6) to a 16-bytes binary blob.

    IPv4 addresses are converted to IPv6 using the standard ::ffff:A.B.C.D
    mapping.

    """
    if isinstance(ipval, int):
        return struct.pack("!QQ", ipval >> 64, ipval & 0xFFFFFFFFFFFFFFFF)
    if isinstance(ipval, bytes):
        # Possibly already a binary representation
        if len(ipval) == 16:
            return ipval
        if len(ipval) == 4:
            return b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" + ipval
        try:
            data = ipval.decode()
        except UnicodeDecodeError as exc:
            raise InvalidIPAddress(ipval) from exc
    else:
        data = ipval
    try:
        return b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" + socket.inet_aton(
            data
        )
    except socket.error:
        pass
    try:
        return socket.inet_pton(socket.AF_INET6, data)
    except socket.error as exc:
        raise InvalidIPAddress(data) from exc


def bin2ip(ipval: AnyStr | int) -> str:
    """Converts a 16-bytes binary blob to an IPv4 or IPv6 standard
    representation. See ip2bin().

    """
    if isinstance(ipval, str):
        try:
            socket.inet_aton(ipval)
            return ipval
        except socket.error:
            pass
        try:
            socket.inet_pton(socket.AF_INET6, ipval)
            return ipval
        except socket.error as exc:
            raise InvalidIPAddress(ipval) from exc
    if isinstance(ipval, int):
        return int2ip(ipval)
    if ipval[:12] == b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff":
        return socket.inet_ntoa(ipval[12:])
    return socket.inet_ntop(socket.AF_INET6, ipval)


def int2mask(mask: int) -> int:
    """Converts the number of bits set to 1 in a mask (the 24 in
    10.0.0.0/24) to the 32-bit integer corresponding to the IP address
    of the mask (ip2int("255.255.255.0") for 24)

    From scapy:utils.py:itom(x).

    """
    return (0xFFFFFFFF00000000 >> mask) & 0xFFFFFFFF


def net2range(network: str) -> tuple[str, str]:
    """Converts a network to a (start, stop) tuple."""
    try:
        net = ipaddress.ip_interface(network).network
    except ValueError as exc:
        try:
            base, mask = network.split("/", 1)
        except ValueError as exc2:
            raise exc2 from exc
        if ":" in base:
            raise
        if base.count(".") > 2:
            raise
        if base.endswith("."):
            base += "0"
        base += ".0" * (3 - base.count("."))
        net = ipaddress.ip_interface(f"{base}/{mask}").network
    return str(net.network_address), str(net.broadcast_address)


def range2nets(rng: tuple[str | int, str | int]) -> Generator[str, None, None]:
    """Converts a (start, stop) tuple to a generator of networks."""
    for net in ipaddress.summarize_address_range(
        ipaddress.ip_address(rng[0]), ipaddress.ip_address(rng[1])
    ):
        yield str(net)


def get_domains(name: str) -> Generator[str, None, None]:
    """Generates the upper domains from a domain name."""
    data = name.split(".")
    return (".".join(data[i:]) for i in range(len(data)))


def _espace_slash(string: str) -> str:
    """This function transforms '\\/' in '/' but leaves '\\\\/' unchanged. This
    is useful to parse regexp from Javascript style (/regexp/).

    """
    escaping = False
    new_string = ""
    for char in string:
        if not escaping and char == "\\":
            escaping = True
        elif escaping and char != "/":
            new_string += "\\" + char
            escaping = False
        else:
            new_string += char
            escaping = False
    return new_string


def _escape_first_slash(string: str) -> str:
    """This function removes the first '\\' if the string starts with '\\/'."""
    if string.startswith("\\/"):
        string = string[1:]
    return string


def str2regexp(string: str) -> str | re.Pattern[str]:
    """This function takes a string and returns either this string or
    a python regexp object, when the string is using the syntax
    /regexp[/flags].
    """
    if not string.startswith("/"):
        return _escape_first_slash(string)
    string = string[1:]
    try:
        string, flags_str = string.rsplit("/", 1)
    except ValueError:
        flags = 0
    else:
        flags = sum(getattr(re, f.upper()) for f in flags_str)
    # Enable slash-escape even if it is not necessary
    return re.compile(_espace_slash(string), flags)


def str2regexpnone(value: str) -> str | re.Pattern[str] | bool:
    """Just like str2regexp, but handle special '-' value, which means
    False.

    """
    if value == "-":
        return False
    return str2regexp(value)


def regexp2pattern(string: str | bytes | re.Pattern) -> tuple[str | bytes, int]:
    """This function takes a regexp or a string and returns a pattern and
    some flags, suitable for use with re.compile(), combined with
    another pattern before. Useful, for example, if you want to create
    a regexp like '^ *Set-Cookie: *[name]=[value]' where name and
    value are regexp.

    """
    if isinstance(string, re.Pattern):
        flags = string.flags
        data = string.pattern
        patterns = ("^", "$", ".*") if isinstance(data, str) else (b"^", b"$", b".*")
        if data.startswith(patterns[0]):
            data = data[1:]
        # elif data.startswith('('):
        #     raise ValueError("Regexp starting with a group are not "
        #                      "(yet) supported")
        else:
            data = patterns[2] + data
        if data.endswith(patterns[1]):
            data = data[:-1]
        # elif data.endswith(')'):
        #     raise ValueError("Regexp ending with a group are not "
        #                      "(yet) supported")
        else:
            data += patterns[2]
        return data, flags
    if isinstance(string, bytes):
        return re.escape(string), 0
    if isinstance(string, str):
        return re.escape(string), re.UNICODE
    raise TypeError()


def str2list(string: AnyStr) -> AnyStr | list[AnyStr]:
    """This function takes a string and returns either this string or
    a list of the coma-or-pipe separated elements from the string.

    """
    patterns = (",", "|") if isinstance(string, str) else (b",", b"|")
    if patterns[0] in string or patterns[1] in string:
        return string.replace(patterns[1], patterns[0]).split(patterns[0])
    return string


_PYVALS = {
    "true": True,
    "false": False,
    "null": None,
    "none": None,
}


def str2pyval(string: str) -> Any:
    """This function takes a string and returns a Python object"""
    try:
        return ast.literal_eval(string)
    except (ValueError, SyntaxError):
        # "special" values, fallback as simple string
        return _PYVALS.get(string, string)


def ports2nmapspec(portlist: Iterable[int]) -> str:
    """This function takes an iterable and returns a string
    suitable for use as argument for Nmap's -p option.

    """
    # unique and sorted (http://stackoverflow.com/a/13605607/3223422)
    portlist = sorted(set(portlist))
    result: list[str] = []
    current: tuple[int | None, int | None] = (None, None)
    for port in portlist:
        if port - 1 == current[1]:
            current = (current[0], port)
        else:
            if current[0] is not None:
                result.append(
                    str(current[0])
                    if current[0] == current[1]
                    else f"{current[0]}-{current[1]}"
                )
            current = (port, port)
    if current[0] is not None:
        result.append(
            str(current[0])
            if current[0] == current[1]
            else f"{current[0]}-{current[1]}"
        )
    return ",".join(result)


def nmapspec2ports(string: str) -> set[int]:
    """This function takes a string suitable for use as argument for
    Nmap's -p option and returns the corresponding set of ports.

    """
    result: set[int] = set()
    for ports in string.split(","):
        if "-" in ports:
            port1, port2 = (int(port) for port in ports.split("-", 1))
            result = result.union(range(port1, port2 + 1))
        else:
            result.add(int(ports))
    return result


def all2datetime(arg: int | float | str | datetime.datetime) -> datetime.datetime:
    """Return a datetime object from an int (timestamp) or an iso
    formatted string '%Y-%m-%d %H:%M:%S'.

    """
    if isinstance(arg, datetime.datetime):
        return arg
    if isinstance(arg, str):
        for fmt in [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
        ]:
            try:
                return datetime.datetime.strptime(arg, fmt)
            except ValueError:
                pass
        raise ValueError(f"time data {arg!r} does not match standard formats")
    if isinstance(arg, (int, float)):
        return datetime.datetime.fromtimestamp(arg)
    raise TypeError(f"{arg!r} is of unknown type.")


# Duration shorthand shared by ``ivre auditcli`` (``--since`` /
# ``--until`` / ``--purge-older-than``) and the ``/cgi/audit/*`` web
# API: ``Ns`` / ``Nm`` / ``Nh`` / ``Nd`` / ``Ny`` (seconds, minutes,
# hours, days, Julian years) or a bare integer count of seconds.
_DURATION_UNITS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "y": 31_557_600,
}

_DURATION_RE = re.compile(r"^(\d+)([smhdy])$")


def parse_duration(raw: str) -> datetime.timedelta:
    """Translate a duration shorthand into a :class:`datetime.timedelta`.

    Accepts ``Ns`` / ``Nm`` / ``Nh`` / ``Nd`` / ``Ny`` (seconds,
    minutes, hours, days, Julian years of 365.25 days) or a bare
    integer count of seconds.

    Raises :class:`ValueError` on a malformed value, or one too large
    to fit in a :class:`datetime.timedelta` (which caps out around 2.7
    million years), so that e.g. ``"999999999999y"`` surfaces as a
    clean error rather than an :class:`OverflowError`.
    """
    match = _DURATION_RE.match(raw)
    if match is None:
        try:
            return datetime.timedelta(seconds=int(raw))
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(
                f"invalid duration {raw!r} (expected Ns / Nm / Nh / Nd / Ny "
                "or a bare integer count of seconds, small enough to fit in "
                "datetime.timedelta)"
            ) from exc
    try:
        return datetime.timedelta(
            seconds=int(match.group(1)) * _DURATION_UNITS[match.group(2)]
        )
    except OverflowError as exc:
        raise ValueError(
            f"invalid duration {raw!r} (too large to fit in datetime.timedelta)"
        ) from exc


def parse_when(raw: str | None) -> datetime.datetime | None:
    """Parse a ``since`` / ``until``-style time bound into a
    timezone-aware (UTC) :class:`datetime.datetime`.

    Shared by ``ivre auditcli --since`` / ``--until`` and the
    ``/cgi/audit/*`` web API ``since`` / ``until`` query parameters so
    a bookmarked Explorer URL maps 1:1 to a CLI invocation. Accepted
    forms:

    * ``None`` / empty string -- returns ``None`` (no bound).
    * Duration shorthand (``"30d"`` / ``"2h"`` / ...) -- interpreted
      as that long *before now*, in UTC.
    * Unix timestamp (``"1716595200"`` / ``"1716595200.0"``) -- UTC.
    * ISO 8601 (``"2026-05-25T00:00:00Z"`` / ``"...+00:00"`` /
      ``"2026-05-25"``) -- a naive value is interpreted as UTC.

    A bare integer is a Unix timestamp here (e.g. ``"3600"`` is
    1970-01-01T01:00Z), not a relative duration; use the explicit
    ``Ns`` shorthand for "N seconds ago".

    Raises :class:`ValueError` on a malformed value.
    """
    if not raw:
        return None
    if _DURATION_RE.match(raw) is not None:
        return datetime.datetime.now(tz=datetime.timezone.utc) - parse_duration(raw)
    try:
        return datetime.datetime.fromtimestamp(float(raw), tz=datetime.timezone.utc)
    except (TypeError, ValueError):
        # Not numeric at all -- fall through to the ISO branch.
        pass
    except (OverflowError, OSError) as exc:
        # Numeric, but the platform can't represent it; surface a clean
        # error rather than falling into the ISO parser.
        raise ValueError(f"invalid datetime {raw!r}: {exc}") from exc
    try:
        parsed = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid datetime {raw!r}: {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def makedirs(dirname: AnyStr) -> None:
    """Makes directories like mkdir -p, raising no exception when
    dirname already exists.

    """
    try:
        os.makedirs(dirname)
    except FileExistsError:
        pass


def cleandir(dirname: AnyStr) -> None:
    """Removes a complete tree, like rm -rf on a directory, raising no
    exception when dirname does not exist.

    """
    try:
        shutil.rmtree(dirname)
    except FileNotFoundError:
        pass


def isfinal(elt: Any) -> bool:
    """Decides whether or not elt is a final element (i.e., an element
    that does not contain other elements)

    """
    return isinstance(elt, (str, int, float, datetime.datetime, re.Pattern))


def diff(doc1: dict[str, Any], doc2: dict[str, Any]) -> dict[str, Any]:
    """NOT WORKING YET - WORK IN PROGRESS - Returns fields that differ
    between two scans.

    """
    keys1 = set(doc1)
    keys2 = set(doc2)
    res: dict[str, Any] = {}
    for key in keys1.symmetric_difference(keys2):
        res[key] = True
    for key in keys1.intersection(keys2):
        if isfinal(doc1[key]) or isfinal(doc2[key]):
            if doc1[key] != doc2[key]:
                res[key] = True
                continue
            continue
        if key in ["categories"]:
            set1 = set(doc1[key])
            set2 = set(doc2[key])
            res[key] = sorted(set1.symmetric_difference(set2))
            if not res[key]:
                del res[key]
            continue
        if key == "extraports":
            res[key] = {}
            for state in set(doc1[key]).union(doc2[key]):
                if doc1[key].get(state) != doc2[key].get(state):
                    res[key][state] = True
            if not res[key]:
                del res[key]
            continue
        if key in ["ports"]:
            res[key] = {}
            kkeys1 = set(t["port"] for t in doc1["ports"])
            kkeys2 = set(t["port"] for t in doc2["ports"])
            for kkey in kkeys1.symmetric_difference(kkeys2):
                res[key][kkey] = True
            for kkey in kkeys1.intersection(kkeys2):
                pass
    return res


def fields2csv_head(fields: dict[str, Any], prefix: str = "") -> list[str]:
    """Given an (ordered) dictionary `fields`, returns a list of the
    fields. NB: recursive function, hence the `prefix` parameter.

    """
    line = []
    for field, subfields in fields.items():
        if subfields is True or callable(subfields):
            line.append(prefix + field)
        elif isinstance(subfields, dict):
            line += fields2csv_head(subfields, prefix=f"{prefix}{field}.")
    return line


def doc2csv(doc: Record, fields: dict[str, Any], nastr: str = "NA") -> list[list]:
    """Given a document and an (ordered) dictionary `fields`, returns
    a list of CSV lines. NB: recursive function.

    """
    lines: list[list] = [[]]
    for field, subfields in fields.items():
        if subfields is True:
            value = doc.get(field)
            if isinstance(value, list):
                lines = [
                    line + [nastr if valelt is None else valelt]
                    for line in lines
                    for valelt in value
                ]
            else:
                lines = [line + [nastr if value is None else value] for line in lines]
        elif callable(subfields):
            value = doc.get(field)
            if isinstance(value, list):
                lines = [
                    line + [nastr if valelt is None else subfields(valelt)]
                    for line in lines
                    for valelt in value
                ]
            else:
                lines = [
                    line + [nastr if value is None else subfields(value)]
                    for line in lines
                ]
        elif isinstance(subfields, dict):
            subdoc = doc.get(field)
            if isinstance(subdoc, list):
                lines = [
                    line + newline
                    for line in lines
                    for subdocelt in subdoc
                    for newline in doc2csv(subdocelt, subfields, nastr=nastr)
                ]
            elif subdoc is None:
                lines = [
                    line + newline
                    for line in lines
                    for newline in doc2csv({}, subfields, nastr=nastr)
                ]
            else:
                lines = [
                    line + newline
                    for line in lines
                    for newline in doc2csv(subdoc, subfields, nastr=nastr)
                ]
    return lines


class FileOpener(BinaryIO):
    """A file-like object, working with gzip or bzip2 compressed files.

    Uses subprocess.Popen() to call zcat or bzcat by default (much
    faster), fallbacks to gzip.open or bz2.BZ2File.

    """

    FILE_OPENERS_MAGIC: dict[bytes, Callable] = {
        b"\x1f\x8b": gzip.open,
        b"BZ": bz2.BZ2File,
    }

    def __init__(self, fname: str | BinaryIO) -> None:
        if not isinstance(fname, str):
            self.fdesc = fname
            self.needsclose = False
            return
        self.needsclose = True
        with open(fname, "rb") as fdesc:
            magic = fdesc.read(2)
        try:
            py_opener = self.FILE_OPENERS_MAGIC[magic]
        except KeyError:
            # Not a compressed file
            # pylint: disable=consider-using-with
            self.fdesc = open(fname, "rb")
            return
        self.fdesc = py_opener(fname)

    def read(self, *args) -> bytes:  # type: ignore
        return self.fdesc.read(*args)

    def readline(self, limit: int = -1) -> bytes:
        return self.fdesc.readline(limit)

    def fileno(self) -> int:
        return self.fdesc.fileno()

    def close(self) -> None:
        # since .close() is explicitly called, we close self.fdesc
        # even when self.close is False.
        self.fdesc.close()

    def __enter__(self) -> FileOpener:
        return self

    def __exit__(
        self,
        exc_type: Type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self.needsclose:
            self.fdesc.close()

    def __iter__(self) -> FileOpener:
        return self

    def __next__(self) -> bytes:
        return next(self.fdesc)

    # The following methods ensure we have a BinaryIO compatible type

    @property
    def closed(self) -> bool:
        return self.fdesc.closed

    @property
    def mode(self) -> str:
        return self.fdesc.mode

    @property
    def name(self) -> str:
        return self.fdesc.name

    def flush(self) -> None:
        self.fdesc.flush()

    def isatty(self) -> bool:
        return self.fdesc.isatty()

    def readable(self) -> bool:
        return self.fdesc.readable()

    def readlines(self, hint: int = -1) -> list[bytes]:
        return self.fdesc.readlines(hint)

    def seekable(self) -> bool:
        return self.fdesc.seekable()

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.fdesc.seek(offset, whence)

    def tell(self) -> int:
        return self.fdesc.tell()

    def truncate(self, size: int | None = None) -> int:
        return self.fdesc.truncate(size)

    def writable(self) -> bool:
        return self.fdesc.writable()

    def write(self, s: bytes) -> int:  # type: ignore[override]
        return self.fdesc.write(s)

    def writelines(self, lines: Iterable[bytes]) -> None:  # type: ignore[override]
        self.fdesc.writelines(lines)


def open_file(fname: str) -> FileOpener:
    return FileOpener(fname)


def recursive_filelisting(
    base_directories: Iterable[str], error: list[bool] | None = None
) -> Generator[str, None, None]:
    """Iterator on filenames in base_directories. Ugly hack: error is a
    one-element list that will be set to True if one of the directories in
    base_directories does not exist.

    """

    for base_directory in base_directories:
        if not os.path.exists(base_directory):
            LOGGER.warning("directory %r does not exist", base_directory)
            if error:
                error[0] = True
            continue
        if not os.path.isdir(base_directory):
            yield base_directory
            continue
        for root, _, files in os.walk(base_directory):
            for leaffile in files:
                yield os.path.join(root, leaffile)


def serialize(obj: Any) -> Any:
    """Return a JSON-compatible representation for `obj`"""
    regexp_types = (re.Pattern, BsonRegex) if USE_BSON else re.Pattern
    if isinstance(obj, regexp_types):
        return f"/{obj.pattern}/{''.join((x.lower() for x in 'ILMSXU' if getattr(re, x) & obj.flags))}"
    if isinstance(obj, datetime.datetime):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.decode()
    if USE_BSON and isinstance(obj, bson.Decimal128):
        # JSON has no decimal type. Render small values (<= the JS
        # safe integer range) as a plain int so JS clients get a
        # native ``number``; render larger values (e.g. IPv6 range
        # sizes wider than /74) as a string to avoid the silent
        # precision loss that ``Number(JSON.parse(...))`` would
        # introduce. The web RIR section uses this for the ``size``
        # field on inet[6]num records.
        as_int = int(obj.to_decimal())
        if -(2**53 - 1) <= as_int <= 2**53 - 1:
            return as_int
        return str(as_int)
    raise TypeError(f"Don't know what to do with {obj!r} ({type(obj)!r})")


def merge_dns_results(
    target: dict[tuple[str, str], dict[str, Any]],
    source: dict[tuple[str, str], dict[str, Any]],
) -> None:
    """Merge a second ``(name, addr) → {types, sources, firstseen,
    lastseen, count}`` mapping into ``target`` in place.

    The merged keys union their ``types`` and ``sources`` sets,
    extend the ``firstseen`` / ``lastseen`` interval, and sum the
    ``count``. Used by both ``ivre.tools.iphost`` (CLI) and the
    ``/cgi/dns`` web endpoint to combine the per-backend
    ``iter_dns`` outputs into a single deduplicated view.
    """
    for key, value in source.items():
        cur_res = target.setdefault(
            key,
            {
                "types": set(),
                "sources": set(),
                "firstseen": value["firstseen"],
                "lastseen": value["lastseen"],
                "count": 0,
            },
        )
        cur_res["types"].update(value.get("types", ()))
        cur_res["sources"].update(value.get("sources", ()))
        cur_res["firstseen"] = min(cur_res["firstseen"], value["firstseen"])
        cur_res["lastseen"] = max(cur_res["lastseen"], value["lastseen"])
        cur_res["count"] += value.get("count", 0)


CLI_ARGPARSER = argparse.ArgumentParser(add_help=False)
# DB
CLI_ARGPARSER.add_argument(
    "--init",
    "--purgedb",
    action="store_true",
    help="Purge or create and initialize the database.",
)
CLI_ARGPARSER.add_argument(
    "--ensure-indexes",
    action="store_true",
    help="Create missing indexes (will lock the database).",
)
CLI_ARGPARSER.add_argument(
    "--update-schema",
    action="store_true",
    help="update (host) schema. Use with --version to specify your current version",
)
# Actions / display modes
CLI_ARGPARSER.add_argument(
    "--delete",
    action="store_true",
    help="DELETE the matched results instead of displaying them.",
)
CLI_ARGPARSER.add_argument(
    "--short", action="store_true", help="Output only IP addresses, one per line."
)
CLI_ARGPARSER.add_argument(
    "--count", action="store_true", help="Count matched results."
)
CLI_ARGPARSER.add_argument(
    "--explain", action="store_true", help="MongoDB specific: .explain() the query."
)
CLI_ARGPARSER.add_argument(
    "--distinct",
    metavar="FIELD",
    help="Output only unique FIELD part of the results, one per line.",
)
CLI_ARGPARSER.add_argument(
    "--json", action="store_true", help="Output results as JSON documents."
)
CLI_ARGPARSER.add_argument(
    "--http-urls",
    action="store_true",
    help="Output results as HTTP URLs, one per line.",
)
CLI_ARGPARSER.add_argument(
    "--http-urls-names",
    action="store_true",
    help="Output results as HTTP URLs, one per line.",
)
CLI_ARGPARSER.add_argument(
    "--http-urls-full",
    action="store_true",
    help="Output results as HTTP URLs, one per line.",
)
CLI_ARGPARSER.add_argument(
    "--from-db",
    metavar="DB_URL",
    help="Get data from the provided URL instead of using IVRE's configuration.",
)
CLI_ARGPARSER.add_argument(
    "--to-db",
    metavar="DB_URL",
    help="Store data to the provided URL instead of displaying them.",
)
CLI_ARGPARSER.add_argument(
    "--sort",
    metavar="FIELD / ~FIELD",
    nargs="+",
    help="Sort results according to FIELD; use ~FIELD to reverse sort order.",
)
CLI_ARGPARSER.add_argument("--limit", type=int, help="Output at most LIMIT results.")
CLI_ARGPARSER.add_argument("--skip", type=int, help="Skip first SKIP results.")


# Country aliases:
#   - UK: GB
#   - EU: 27 EU member states, + EU itself, for historical reasons
COUNTRY_ALIASES: dict[str, str | list[str]] = {
    "UK": "GB",
    "EU": [
        "AT",
        "BE",
        "BG",
        "HR",
        "CY",
        "CZ",
        "DK",
        "EE",
        "FI",
        "FR",
        "DE",
        "GR",
        "HU",
        "IE",
        "IT",
        "LV",
        "LT",
        "LU",
        "MT",
        "NL",
        "PL",
        "PT",
        "RO",
        "SK",
        "SI",
        "ES",
        "SE",
        "EU",
    ],
}


def country_unalias(country: str | Iterable[str]) -> str | list[str]:
    """Takes either a country code (or an iterator of country codes)
    and returns either a country code or a list of country codes.

    Current aliases are:

      - "UK": alias for "GB".

      - "EU": alias for a list containing the list of the country
        codes of the European Union member states. It also includes
        "EU" itself, because that was a valid "country" code in
        previous Maxmind GeoIP databases.

    """
    if isinstance(country, str):
        return COUNTRY_ALIASES.get(country, country)
    if hasattr(country, "__iter__"):
        empty: list[str] = []
        return functools.reduce(
            lambda x, y: x + (y if isinstance(y, list) else [y]),
            (country_unalias(country_elt) for country_elt in country),
            empty,
        )
    raise TypeError("country should be a string or an iterable of strings")


_WORDS = re.compile(b"\\w+")


def screenwords(imgdata: bytes) -> list[str] | None:
    """Takes an image and returns a list of the words seen by the OCR"""
    if config.TESSERACT_CMD is not None:
        # pylint: disable=consider-using-with
        proc = subprocess.Popen(
            [config.TESSERACT_CMD, "stdin", "stdout"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        proc.stdin.write(imgdata)
        proc.stdin.close()
        words = set()
        result = []
        size = MAXVALLEN
        for line in proc.stdout:
            if not size:
                break
            for word_match in _WORDS.finditer(line):
                word_bytes = word_match.group()
                try:
                    word = word_bytes.decode().lower()
                except UnicodeDecodeError:
                    continue
                if word in words:
                    continue
                if len(word) <= size:
                    words.add(word)
                    result.append(word)
                    size -= len(word)
                else:
                    # When we meet the first word that would make
                    # result too big, we stop immediately. This
                    # choice has been made to limit the time spent
                    # here.
                    size = 0
                    break
        if result:
            return result
    return None


if USE_PIL:

    def _img_size(bbox: tuple[int, int, int, int]) -> int:
        """Returns the size of a given `bbox`"""
        return (bbox[2] - bbox[0]) * (bbox[3] - bbox[1])

    def _trim_image(img: PIL.Image, tolerance: int) -> tuple[int, int, int, int] | None:
        """Returns the tiniest `bbox` to trim `img`"""
        result = None
        for pixel in [
            (0, 0),
            (img.size[0] - 1, 0),
            (0, img.size[1] - 1),
            (img.size[0] - 1, img.size[1] - 1),
        ]:
            if (
                result is not None
                and result[0] < pixel[0] < result[2] - 1
                and result[1] < pixel[1] < result[3] - 1
            ):
                # This pixel is already removed by current result
                continue
            bkg = PIL.Image.new(img.mode, img.size, img.getpixel(pixel))
            diffbkg = PIL.ImageChops.difference(img, bkg)
            if tolerance:
                diffbkg = PIL.ImageChops.add(diffbkg, diffbkg, 2.0, -tolerance)
            bbox = diffbkg.getbbox()
            if not bbox:
                # Image no longer exists after trim
                return None
            if result is None:
                result = bbox
            elif _img_size(bbox) < _img_size(result):
                result = bbox
        return result

    def trim_image(
        imgdata: bytes, tolerance: int = 1, minborder: int = 10
    ) -> bytes | bool:
        """Trims the image, `tolerance` is an integer from 0 (not
        tolerant, trims region with the exact same color) to 255
        (too tolerant, will trim the whole image).

        """
        img = PIL.Image.open(BytesIO(imgdata))
        if img.mode == "RGBA":
            new_img = PIL.Image.new("RGB", img.size, (255, 255, 255))
            new_img.paste(img, mask=img.split()[3])
            img = new_img
        bbox = _trim_image(img, tolerance)
        if bbox:
            newbbox = (
                max(bbox[0] - minborder, 0),
                max(bbox[1] - minborder, 0),
                img.size[0] - max(img.size[0] - bbox[2] - minborder, 0),
                img.size[1] - max(img.size[1] - bbox[3] - minborder, 0),
            )
            if newbbox != (0, 0, img.size[0], img.size[1]):
                out = BytesIO()
                img.crop(newbbox).save(out, format="jpeg")
                out.seek(0)
                return out.read()
            # Image does not need to be modified
            return True
        # Image no longer exists after trim
        return False

else:

    def trim_image(
        imgdata: bytes, tolerance: int = 1, minborder: int = 10
    ) -> bytes | bool:
        """Stub function used when PIL cannot be found"""
        LOGGER.warning("Python PIL not found, screenshots will not be trimmed")
        return imgdata


_PORTS: dict[str, dict[int, float]] = {}
_PORTS_POPULATED = False


def _set_ports() -> None:
    """Populate _PORTS global dict, based on nmap-services when available
    (and found), with a fallback to /etc/services.

        This function is called on module load.

    """
    global _PORTS_POPULATED
    try:
        # pylint: disable=consider-using-with
        assert config.NMAP_SHARE_PATH is not None
        fdesc = open(
            os.path.join(config.NMAP_SHARE_PATH, "nmap-services"), encoding="utf8"
        )
    except (IOError, AttributeError, AssertionError):
        try:
            with open("/etc/services", encoding="utf8") as fdesc:
                for line in fdesc:
                    try:
                        _, port_s = line.split("#", 1)[0].split(None, 2)
                        port_s, proto = port_s.split("/", 1)
                        port = int(port_s)
                    except ValueError:
                        continue
                    _PORTS.setdefault(proto, {})[port] = 0.5
        except IOError:
            pass
    else:
        for line in fdesc:
            try:
                _, port_s, freq_s = line.split("#", 1)[0].split(None, 3)
                port_s, proto = port_s.split("/", 1)
                port = int(port_s)
                freq = float(freq_s)
            except ValueError:
                continue
            _PORTS.setdefault(proto, {})[port] = freq
        fdesc.close()
    for proto, entry in config.KNOWN_PORTS.items():
        for port, proba in entry.items():
            _PORTS.setdefault(proto, {})[port] = proba
    _PORTS_POPULATED = True


def guess_srv_port(port1: int, port2: int, proto: str = "tcp") -> int:
    """Returns 1 when port1 is probably the server port, -1 when that's
    port2, and 0 when we cannot tell.

    """
    if not _PORTS_POPULATED:
        _set_ports()
    ports = _PORTS.get(proto, {})
    val1, val2 = ports.get(port1, 0), ports.get(port2, 0)
    cmpval = (val1 > val2) - (val1 < val2)
    if not cmpval:
        return (port2 > port1) - (port2 < port1)
    return cmpval


_NMAP_PROBES: dict[
    str,
    dict[str, NmapProbeRec],
] = {}
_NMAP_PROBES_POPULATED = False
_NMAP_CUR_PROBE: NmapProbe | None = None
_NMAP_CUR_FALLBACK: list[str] | None = None


def _read_nmap_probes() -> None:
    global _NMAP_CUR_PROBE, _NMAP_CUR_FALLBACK, _NMAP_PROBES_POPULATED
    _NMAP_CUR_PROBE = None
    _NMAP_CUR_FALLBACK = None

    def parse_line(line: bytes) -> None:
        global _NMAP_CUR_PROBE, _NMAP_CUR_FALLBACK
        if line.startswith(b"match "):
            line = line[6:]
            soft = False
        elif line.startswith(b"softmatch "):
            line = line[10:]
            soft = True
        elif line.startswith(b"fallback "):
            assert _NMAP_CUR_FALLBACK is not None
            _NMAP_CUR_FALLBACK.append(line[9:].decode())
            return
        elif line.startswith(b"Probe "):
            _NMAP_CUR_PROBE = []
            _NMAP_CUR_FALLBACK = []
            probe: bytes | None
            proto, name, probe = line[6:].split(b" ", 2)
            if not (len(probe) >= 3 and probe[:2] == b"q|"):
                LOGGER.warning("Invalid nmap probe %r", probe)
                return
            while not probe[-1:] == b"|":
                try:
                    probe = probe.rsplit(b" ", 1)[-2]
                except IndexError:
                    LOGGER.warning("Invalid nmap probe %r", probe)
                    probe = None
                    break
            if probe is None:
                return
            probe = nmap_decode_data(probe[2:-1].decode(), arbitrary_escapes=True)
            assert _NMAP_CUR_PROBE is not None
            assert _NMAP_CUR_FALLBACK is not None
            _NMAP_PROBES.setdefault(proto.lower().decode(), {})[name.decode()] = {
                "probe": probe,
                "fp": _NMAP_CUR_PROBE,
                "fallbacks": _NMAP_CUR_FALLBACK,
            }
            return
        else:
            return
        service, data = line.split(b" ", 1)
        info: dict[str, Any] = {"soft": soft}
        while data:
            if data.startswith(b"cpe:"):
                key = "cpe"
                data = data[4:]
            else:
                key = data[0:1].decode()
                data = data[1:]
            sep = data[0:1]
            data = data[1:]
            index = data.index(sep)
            value = data[:index]
            value_out: re.Pattern[bytes] | str
            data = data[index + 1 :]
            flag = b""
            if data:
                if b" " in data:
                    flag, data = data.split(b" ", 1)
                else:
                    flag, data = data, b""
            if key == "m":
                if value.endswith(b"\\r\\n"):
                    value = value[:-4] + b"(?:\\r\\n|$)"
                elif value.endswith(b"\\\\n"):
                    value = value[:3] + b"(?:\\\\n|$)"
                elif value.endswith(b"\\n"):
                    value = value[:-2] + b"(?:\\n|$)"
                value_out = re.compile(
                    value,
                    flags=sum(
                        getattr(re, f) if hasattr(re, f) else 0
                        for f in flag.decode().upper()
                    ),
                )
                flag = b""
            else:
                try:
                    value_out = value.decode("utf-8")
                except UnicodeDecodeError:
                    value_out = repr(value)
            if key == "cpe":
                info.setdefault(key, []).append(value_out)
            else:
                info[key] = (value_out, flag)
            data = data.lstrip(b" ")
        assert _NMAP_CUR_PROBE is not None
        _NMAP_CUR_PROBE.append((service.decode(), info))

    try:
        assert config.NMAP_SHARE_PATH is not None
        with open(
            os.path.join(config.NMAP_SHARE_PATH, "nmap-service-probes"), "rb"
        ) as fdesc:
            for fline in fdesc:
                parse_line(fline[:-1])
    except (AttributeError, AssertionError, TypeError, IOError):
        LOGGER.warning("Cannot read Nmap service fingerprint file.", exc_info=True)
    del _NMAP_CUR_PROBE, _NMAP_CUR_FALLBACK
    _NMAP_PROBES_POPULATED = True


def get_nmap_svc_fp(proto: str = "tcp", probe: str = "NULL") -> NmapProbeRec:
    if not _NMAP_PROBES_POPULATED:
        _read_nmap_probes()
    return _NMAP_PROBES[proto][probe]


def get_nmap_probes(proto: str) -> dict[bytes, str]:
    if not _NMAP_PROBES_POPULATED:
        _read_nmap_probes()
    return {value["probe"]: name for name, value in _NMAP_PROBES[proto].items()}


def match_nmap_svc_fp(
    output: bytes, proto: str = "tcp", probe: str = "NULL", soft: bool = False
) -> NmapServiceMatch:
    """Take output from a given probe and return the closest nmap
    fingerprint."""
    softmatch: NmapServiceMatch = {}
    result: NmapServiceMatch = {}
    try:
        probe_data = get_nmap_svc_fp(
            proto=proto,
            probe=probe,
        )
        fingerprints = probe_data["fp"]
    except KeyError:
        pass
    else:
        fallbacks = probe_data.get("fallbacks")
        for service, fingerprint in fingerprints:
            match = fingerprint["m"][0].search(output)
            if match is not None:
                if probe == "NULL" and service == "landesk-rc":
                    # This Nmap fingerprint sucks: it is just a size
                    # check with a simple rule to exclude values
                    # starting with HTTP, RTSP or SIP. This gives too
                    # many false positive matches. According to a
                    # comment, the values are supposed to be
                    # random. Let's at least make sure it contains
                    # enough different chars.
                    if len(set(output)) < 100:
                        continue
                doc = softmatch if fingerprint["soft"] else result
                if service.startswith("ssl/"):
                    doc["service_name"] = service[4:]
                    doc["service_tunnel"] = "ssl"
                else:
                    doc["service_name"] = service
                for elt, key in NMAP_FINGERPRINT_IVRE_KEY.items():
                    if elt in fingerprint:
                        if elt == "cpe":
                            data_cpe = [
                                f"cpe:/{nmap_svc_fp_format_data(value, match)}"
                                for value in fingerprint[elt]
                            ]
                            if data_cpe:
                                assert key == "cpe"
                                doc["cpe"] = data_cpe
                        else:
                            data = nmap_svc_fp_format_data(fingerprint[elt][0], match)
                            if data:
                                # key is in
                                # NMAP_FINGERPRINT_IVRE_KEY.values()
                                # and is not "cpe"
                                doc[key] = data  # type: ignore
                if not fingerprint["soft"]:
                    return result
        if fallbacks:
            for fallback in fallbacks:
                # Hack: in Nmap fingerprint file, nothing specifies
                # the protocol of the fallback probe. However, the
                # same probe may exist with different
                # protocols. Usually, the fallback probes use the same
                # protocol than the original probe; the only
                # exceptions so far are DNSStatusRequestTCP (fallback
                # DNSStatusRequest) and DNSVersionBindReqTCP (fallback
                # DNSVersionBindReq)
                if proto == "tcp" and f"{fallback}TCP" == probe:
                    fallback_result = match_nmap_svc_fp(
                        output, proto="udp", probe=fallback, soft=soft
                    )
                else:
                    fallback_result = match_nmap_svc_fp(
                        output, proto=proto, probe=fallback, soft=soft
                    )
                if fallback_result.get("soft"):
                    softmatch = fallback_result
                else:
                    return fallback_result
    if softmatch and soft:
        softmatch["soft"] = True
    return softmatch


_NMAP_PAYLOADS: dict[bytes, str] = {}
_NMAP_PAYLOADS_POPULATED = False


def _read_nmap_payloads() -> None:
    global _NMAP_PAYLOADS_POPULATED

    def _parse_line(line: str) -> Generator[str, None, None]:
        status = 0
        for c in line:
            if not status:
                if c in {"#", "\r", "\n"}:
                    return
                yield c
                if c == '"':
                    status = 1
            elif status == 1:
                if c in {"\r", "\n"}:
                    LOGGER.warning("Unexpected EOL while reading line %r", line)
                    return
                yield c
                if c == '"':
                    status = 0

    try:
        cur_probe = None
        cur_line = []
        assert config.NMAP_SHARE_PATH is not None
        with open(
            os.path.join(config.NMAP_SHARE_PATH, "nmap-payloads"), "r", encoding="utf8"
        ) as fdesc:
            for line in fdesc:
                line = "".join(_parse_line(line.strip()))
                if not line.strip():
                    continue
                if line.startswith("source "):
                    continue
                if line.startswith("udp "):
                    line_l = line.strip().split(" ", 2)[1:]
                    if cur_probe is not None:
                        _NMAP_PAYLOADS[nmap_decode_data("".join(cur_line))] = cur_probe
                    cur_probe = line_l.pop(0)
                    if line_l:
                        line = line_l[0]
                        if len(line) > 3 and line[0] == line[-1] == '"':
                            line = line[1:-1]
                        cur_line = [line]
                    else:
                        cur_line = []
                elif line.startswith('"'):
                    if len(line.strip()) > 1 and line[-1] == '"':
                        line = line[1:-1]
                    cur_line.append(line)
        if cur_probe is not None:
            _NMAP_PAYLOADS[nmap_decode_data("".join(cur_line))] = cur_probe
    except FileNotFoundError:
        # This file has been removed from Nmap in 7.94 and is now
        # obsolete.
        pass
    except (AttributeError, AssertionError, TypeError, IOError):
        LOGGER.warning("Cannot read Nmap service fingerprint file.", exc_info=True)
    _NMAP_PAYLOADS_POPULATED = True


def get_nmap_udp_payloads() -> dict[bytes, str]:
    if not _NMAP_PAYLOADS_POPULATED:
        _read_nmap_payloads()
    return _NMAP_PAYLOADS


_IKESCAN_VENDOR_IDS: list[tuple[bytes, re.Pattern[bytes]]]
_IKESCAN_VENDOR_IDS_POPULATED = False


def _read_ikescan_vendor_ids() -> None:
    global _IKESCAN_VENDOR_IDS, _IKESCAN_VENDOR_IDS_POPULATED
    try:
        assert config.DATA_PATH is not None
        with open(os.path.join(config.DATA_PATH, "ike-vendor-ids"), "rb") as fdesc:
            sep = re.compile(b"\\t+")
            _IKESCAN_VENDOR_IDS = [
                (
                    line[0],
                    re.compile(line[1].replace(b"[[:xdigit:]]", b"[0-9a-f]"), re.I),
                )
                for line in (
                    sep.split(line, 1)
                    for line in (line.strip().split(b"#", 1)[0] for line in fdesc)
                    if line
                )
            ]
    except (AttributeError, AssertionError, IOError):
        LOGGER.warning("Cannot read ike-scan vendor IDs file.", exc_info=True)
    _IKESCAN_VENDOR_IDS_POPULATED = True


def get_ikescan_vendor_ids() -> list[tuple[bytes, re.Pattern[bytes]]]:
    if not _IKESCAN_VENDOR_IDS_POPULATED:
        _read_ikescan_vendor_ids()
    return _IKESCAN_VENDOR_IDS


def find_ike_vendor_id(vendorid: bytes) -> bytes | None:
    vid = encode_hex(vendorid)
    for name, sig in get_ikescan_vendor_ids():
        if sig.search(vid):
            return name
    return None


_MANUF_DB_LAST_ADDR: list[int] = []
_MANUF_DB_VALUES: list[tuple[str, str | None] | None] = []
_MANUF_DB_POPULATED = False


def _mac2int(value: str) -> int:
    """Converts a MAC address to an integer"""
    return sum(
        v << (40 - 8 * i) for i, v in enumerate(int(v, 16) for v in value.split(":"))
    )


def _int2macmask(mask: int) -> int:
    """Converts the number of bits set to 1 in a mask to the 48-bit
    integer usable as a mask.

    """
    return (0xFFFFFFFFFFFF000000000000 >> mask) & 0xFFFFFFFFFFFF


def _read_wireshark_manuf_db() -> None:
    global _MANUF_DB_POPULATED

    sep = re.compile("\t+")

    if config.DATA_PATH is None:
        return

    def parse_line(line: str) -> None:
        line = line.split("#", 1)[0]
        if not line:
            return
        line = line.strip()
        if not line:
            return
        comment: str | None
        try:
            addr, manuf, comment = sep.split(line, 2)
        except ValueError:
            try:
                addr, manuf = sep.split(line, 1)
            except ValueError:
                LOGGER.warning(
                    "Cannot parse a line from Wireshark manufacturer database [%r].",
                    line,
                    exc_info=True,
                )
                return
            comment = None
        if "/" in addr:
            addr, mask_s = addr.split("/")
            mask = int(mask_s)
        else:
            mask = (addr.count(":") + 1) * 8
        addr += ":00" * (5 - addr.count(":"))
        try:
            addr_int = _mac2int(addr)
        except ValueError:
            LOGGER.warning(
                "Cannot parse a line from Wireshark manufacturer database [%r].",
                line,
            )
            return
        if _MANUF_DB_LAST_ADDR and _MANUF_DB_LAST_ADDR[-1] != addr_int - 1:
            _MANUF_DB_LAST_ADDR.append(addr_int - 1)
            _MANUF_DB_VALUES.append(None)
        elif _MANUF_DB_VALUES and _MANUF_DB_VALUES[-1] == (
            manuf,
            comment,
        ):
            _MANUF_DB_LAST_ADDR.pop()
            _MANUF_DB_VALUES.pop()
        _MANUF_DB_LAST_ADDR.append(
            (addr_int & _int2macmask(mask)) + 2 ** (48 - mask) - 1
        )
        _MANUF_DB_VALUES.append((manuf, comment))

    try:
        with open(
            os.path.join(config.DATA_PATH, "manuf"), "r", encoding="utf8"
        ) as fdesc:
            for line in fdesc:
                parse_line(line[:-1])
    except (AttributeError, TypeError, IOError):
        LOGGER.warning("Cannot read Wireshark manufacturer database.", exc_info=True)
    _MANUF_DB_POPULATED = True


def get_wireshark_manuf_db() -> tuple[list[int], list[tuple[str, str | None] | None]]:
    if not _MANUF_DB_POPULATED:
        _read_wireshark_manuf_db()
    return _MANUF_DB_LAST_ADDR, _MANUF_DB_VALUES


def mac2manuf(mac: str) -> tuple[str, str | None] | None:
    last_addr, values = get_wireshark_manuf_db()
    try:
        return values[bisect_left(last_addr, _mac2int(mac))]
    except IndexError:
        # empty lists, a warning must have been issued on db load
        return None


# Nmap (and Zeek) encoding & decoding


_REPRS = {13: "\\r", 10: "\\n", 9: "\\t", 92: "\\\\"}
_RAWS = {"r": b"\r", "n": b"\n", "t": b"\t", "\\": b"\\", "0": b"\x00", '"': b'"'}


def nmap_encode_data(data: bytes) -> str:
    """Encode binary data (bytes) to a string (str) as Nmap would encode it."""
    return "".join(
        _REPRS[d] if d in _REPRS else chr(d) if 32 <= d <= 126 else f"\\x{d:02x}"
        for d in data
    )


def zeek_encode_data(data: bytes) -> str:
    """Encode binary data (bytes) to a string (str) as Zeek would encode it."""
    return "".join(
        "\\\\" if d == 92 else chr(d) if 32 <= d <= 126 else f"\\x{d:02x}" for d in data
    )


def _nmap_decode_data(
    data: str, arbitrary_escapes: bool = False
) -> Generator[bytes, None, None]:
    status = 0
    first_byte = -1
    for char in data:
        if not status:
            # not in an escape sequence
            if char == "\\":
                status = 1
                continue
            yield char.encode()
            continue
        if status == 1:
            # after a backslash
            if char in _RAWS:
                yield _RAWS[char]
                status = 0
                continue
            if char == "x":
                status = 2
                continue
            if arbitrary_escapes:
                LOGGER.debug("nmap_decode_data: unnecessary escape %r", "\\" + char)
            else:
                LOGGER.warning("nmap_decode_data: cannot decode %r", "\\" + char)
                yield b"\\"
            yield char.encode()
            status = 0
            continue
        if status == 2:
            # after \x
            try:
                first_byte = int(char, 16)
            except ValueError:
                LOGGER.warning("nmap_decode_data: cannot decode %r", "\\x" + char)
                yield b"\\x"
                yield char.encode()
                status = 0
                continue
            status = 3
            continue
        if status == 3:
            # after \x?
            try:
                value = bytes([first_byte * 16 + int(char, 16)])
            except ValueError:
                LOGGER.warning(
                    "nmap_decode_data: cannot decode %r", f"\\x{first_byte:x}{char}"
                )
                yield (f"\\x{first_byte:x}{char}").encode()
                status = 0
                continue
            yield value
            first_byte = -1
            status = 0
            continue
    if status:
        LOGGER.warning("nmap_decode_data: invalid escape sequence at end of string")


def nmap_decode_data(data: str, arbitrary_escapes: bool = False) -> bytes:
    return b"".join(_nmap_decode_data(data, arbitrary_escapes=arbitrary_escapes))


def _nmap_command_match_subst(match_num: int) -> re.Pattern[str]:
    return re.compile(f'\\$SUBST\\({match_num},"([^"]*)","([^"]*)"\\)')


def _nmap_command_match_i(match_num: int) -> re.Pattern[str]:
    return re.compile(f'\\$I\\({match_num},"([<>])"\\)')


def nmap_svc_fp_format_data(data: str, match: re.Match) -> str | None:
    for i, value in enumerate(match.groups()):
        if value is None:
            if (
                f"${i + 1}" in data
                or f"$P({i + 1})" in data
                or f"$I({i + 1}," in data
                or f"$SUBST({i + 1}," in data
            ):
                return None
            continue
        data = data.replace(f"${i + 1}", nmap_encode_data(value))
        data = data.replace(f"$P({i + 1})", nmap_encode_data(only_printable(value)))
        # pylint: disable=cell-var-from-loop
        data = _nmap_command_match_subst(i + 1).sub(
            # we know m.groups() is a tuple[str, str]
            lambda m: nmap_encode_data(value).replace(*m.groups()),  # type: ignore
            data,
        )
        if len(value) == 2:
            # $I(x,"<") or $I(x,">") may exist
            data = _nmap_command_match_i(i + 1).sub(
                lambda m: str(struct.unpack(f"{m.groups()[0]}H", value)[0]),
                data,
            )
    return data


def normalize_props(props: list | dict) -> dict:
    """Returns a normalized property list/dict so that (roughly):
    - a list [k] gives {k: str(k)}
    - a dict {k: v} gives {k: str(k) if v is None else str(v)}
    """
    if not isinstance(props, dict):
        props = dict.fromkeys(props)
    for key, value in props.items():
        if isinstance(value, str) and value.startswith("{") and value.endswith("}"):
            props[key] = value[1:-1]
    props = {
        key: str(key) if value is None else str(value) for key, value in props.items()
    }
    return props


def tz_offset(timestamp: int | float | None = None) -> int:
    """
    Returns the offset between UTC and local time at "timestamp".
    """
    if timestamp is None:
        timestamp = time.time()
    utc_offset = datetime.datetime.fromtimestamp(
        timestamp
    ) - datetime.datetime.utcfromtimestamp(timestamp)
    return int(utc_offset.total_seconds())


def datetime2utcdatetime(dtm: datetime.datetime) -> datetime.datetime:
    """
    Returns the given datetime in UTC. dtm is expected to be in local
    timezone.
    """
    offset = tz_offset(timestamp=dtm.timestamp())
    delta = datetime.timedelta(seconds=offset)
    return dtm - delta


_UNITS = [""]
_UNITS.extend("kMGTPEZY")


def num2readable(value: int | float) -> str:
    idx = int(math.log(value, 1000))
    try:
        unit = _UNITS[idx]
    except IndexError:
        unit = "Y"
        idx = 1000**8
    else:
        idx = 1000**idx
    if isinstance(value, float):
        return f"{value / float(idx):.3f}{unit}"
    return f"{int(value / float(idx))}{unit}"


def decode_hex(value: AnyStr) -> bytes:
    if isinstance(value, str):
        return bytes.fromhex(value)
    return bytes.fromhex(value.decode())


def encode_hex(value: bytes) -> bytes:
    return value.hex().encode()


def decode_b64(value: bytes) -> bytes:
    return base64.decodebytes(value)


def encode_b64(value: bytes) -> bytes:
    return base64.encodebytes(value).replace(b"\n", b"")


def printable(string: AnyStr) -> AnyStr:
    if isinstance(string, bytes):
        return bytes(c if 32 <= c <= 126 else 46 for c in string)
    return "".join(c if " " <= c <= "~" else "." for c in string)


def only_printable(string: AnyStr) -> AnyStr:
    if isinstance(string, bytes):
        return bytes(c for c in string if 32 <= c <= 126)
    return "".join(c for c in string if " " <= c <= "~")


SSH_KEYS = {
    "ecdsa-sha2-nistp256": "ECDSA",
}


def _parse_ssh_key(data: bytes) -> Generator[bytes, None, None]:
    """Generates SSH key elements"""
    while data:
        length = struct.unpack(">I", data[:4])[0]
        yield data[4 : 4 + length]
        data = data[4 + length :]


def parse_ssh_key(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {
        hashtype: hashlib.new(hashtype, data).hexdigest()
        for hashtype in ["md5", "sha1", "sha256"]
    }
    parsed = _parse_ssh_key(data)
    try:
        keytype = info["algo"] = next(parsed).decode()
    except Exception:
        LOGGER.warning("Cannot parse SSH host key from data %r", data)
        return info
    if keytype == "ssh-rsa":
        try:
            info["exponent"], info["modulus"] = (
                int(encode_hex(elt), 16) for elt in parsed
            )
        except Exception:
            LOGGER.info(
                "Cannot parse SSH RSA host key from data %r", data, exc_info=True
            )
        else:
            info["bits"] = int(math.ceil(math.log(info["modulus"], 2)))
            # convert integer to strings to prevent overflow errors
            # (e.g., "MongoDB can only handle up to 8-byte ints")
            for val in ["exponent", "modulus"]:
                try:
                    # with large SSH keys, it could lead to an exception
                    info[val] = str(info[val])
                except ValueError as exc:
                    try:
                        sys.set_int_max_str_digits(0)
                    except AttributeError:
                        raise exc from exc
                    info[val] = str(info[val])
    elif keytype == "ssh-dss":
        info["bits"] = int(math.ceil(math.log(int(encode_hex(next(parsed)), 16), 2)))
    elif keytype == "ecdsa-sha2-nistp256":
        info["bits"] = 256
    elif keytype == "ssh-ed25519":
        info["bits"] = len(next(parsed)) * 8
    else:
        LOGGER.debug("Cannot get key size for type %r (data %r)", keytype, data)
    return info


# https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xhtml
# Consulted february 2019
_ADDR_TYPES = [
    "Unspecified",
    "Loopback",
    "Reserved",
    "Current-Net",
    None,
    "Private",
    None,
    "CGN",
    None,
    "Loopback",
    None,
    "Link-Local",
    None,
    "Private",
    None,
    "Reserved",
    None,
    "Documentation",
    None,
    "IPv6-to-IPv4",
    None,
    "Private",
    None,
    "Benchmark",
    None,
    "Documentation",
    None,
    "Documentation",
    None,
    "Multicast",
    "Reserved",
    "Broadcast",
    "Reserved",
    "Well-known prefix",
    "Reserved",
    # RFC 6666 Remote Triggered Black Hole
    "Discard (RTBH)",
    "Reserved",
    None,
    "Protocol assignments",
    None,
    "Documentation",
    None,
    "6to4",
    None,
    "Reserved",
    "Unique Local Unicast",
    "Reserved",
    "Link Local Unicast",
    "Reserved",
    "Multicast",
]

_ADDR_TYPES_LAST_IP = [
    ip2int("::"),
    ip2int("::1"),
    ip2int("::fffe:ffff:ffff"),
    ip2int("::ffff:0.255.255.255"),
    ip2int("::ffff:9.255.255.255"),
    ip2int("::ffff:10.255.255.255"),
    ip2int("::ffff:100.63.255.255"),
    ip2int("::ffff:100.127.255.255"),
    ip2int("::ffff:126.255.255.255"),
    ip2int("::ffff:127.255.255.255"),
    ip2int("::ffff:169.253.255.255"),
    ip2int("::ffff:169.254.255.255"),
    ip2int("::ffff:172.15.255.255"),
    ip2int("::ffff:172.31.255.255"),
    ip2int("::ffff:191.255.255.255"),
    ip2int("::ffff:192.0.0.255"),
    ip2int("::ffff:192.0.1.255"),
    ip2int("::ffff:192.0.2.255"),
    ip2int("::ffff:192.88.98.255"),
    ip2int("::ffff:192.88.99.255"),
    ip2int("::ffff:192.167.255.255"),
    ip2int("::ffff:192.168.255.255"),
    ip2int("::ffff:198.17.255.255"),
    ip2int("::ffff:198.19.255.255"),
    ip2int("::ffff:198.51.99.255"),
    ip2int("::ffff:198.51.100.255"),
    ip2int("::ffff:203.0.112.255"),
    ip2int("::ffff:203.0.113.255"),
    ip2int("::ffff:223.255.255.255"),
    ip2int("::ffff:239.255.255.255"),
    ip2int("::ffff:255.255.255.254"),
    ip2int("::ffff:255.255.255.255"),
    ip2int("64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("64:ff9b::ffff:ffff"),
    ip2int("ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("100::ffff:ffff:ffff:ffff"),
    ip2int("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ip2int("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
]


def get_addr_type(addr: str) -> str | None:
    """Returns the type (Private, Loopback, etc.) of an IPv4 address, or
    None if it is a "normal", usable address.

    """

    if ":" not in addr:
        addr = f"::ffff:{addr}"
    try:
        data = ip2int(addr)
    except (TypeError, socket.error):
        return None
    return _ADDR_TYPES[bisect_left(_ADDR_TYPES_LAST_IP, data)]


_CERTINFOS = [
    re.compile(
        b"\n *"
        b"Issuer: (?P<issuer>.*)"
        b"\n(?:.*\n)* *"
        b"Not Before *: (?P<not_before>.*)"
        b"\n(?:.*\n)* *"
        b"Not After *: (?P<not_after>.*)"
        b"\n(?:.*\n)* *"
        b"Subject: (?P<subject>.*)"
        b"\n(?:.*\n)* *"
        b"Public Key Algorithm: (?P<type>rsaEncryption)"
        b"\n *"
        b"(?:RSA )?Public-Key: \\((?P<bits>[0-9]+) bit\\)"
        b"\n *"
        b"Modulus: *\n(?P<modulus>[\\ 0-9a-f:\n]+)"
        b"\n *"
        b"Exponent: (?P<exponent>[0-9]+) .*"
        b"(?:\n|$)"
    ),
    re.compile(
        b"\n *"
        b"Issuer: (?P<issuer>.*)"
        b"\n(?:.*\n)* *"
        b"Not Before *: (?P<not_before>.*)"
        b"\n(?:.*\n)* *"
        b"Not After *: (?P<not_after>.*)"
        b"\n(?:.*\n)* *"
        b"Subject: (?P<subject>.*)"
        b"\n(?:.*\n)* *"
        b"Public Key Algorithm: (?P<type>.*)"
        b"(?:\n|$)"
    ),
]

_CERTINFOS_EXT_SAN = re.compile(
    b"\n *"
    b"X509v3 Subject Alternative Name: *(?:critical *)?\n *(?P<san>.*)"
    b"(?:\n|$)"
)

_CERTINFOS_EXT_BC = re.compile(
    b"\n *" b"X509v3 Basic Constraints: *(?:critical *)?\n *(?P<bc>.*)" b"(?:\n|$)"
)

_CERTKEYS = {
    "C": "countryName",
    "CN": "commonName",
    "DC": "domainComponent",
    "L": "localityName",
    "O": "organizationName",
    "OU": "organizationalUnitName",
    "ST": "stateOrProvinceName",
    "SN": "surname",
}

_CERTALGOS = {
    6: "rsaEncryption",
    408: "id-ecPublicKey",
    116: "id-dsa",
    28: "dhpublicnumber",
}

_CERTKEYTYPES = {
    6: "rsa",
    408: "ec",
    116: "dsa",
    28: "dh",
}

PUBKEY_TYPES = {
    "rsaEncryption": "rsa",
    "id-ecPublicKey": "ec",
    "id-dsa": "dsa",
    "dhpublicnumber": "dh",
}

PUBKEY_REV_TYPES = {val: key for key, val in PUBKEY_TYPES.items()}


def _parse_datetime(value: bytes) -> datetime.datetime | None:
    try:
        return datetime.datetime.strptime(value.decode(), "%Y%m%d%H%M%S%z")
    except ValueError:
        return datetime.datetime.strptime(value.decode()[:14], "%Y%m%d%H%M%S")
    except Exception:
        LOGGER.warning("Cannot parse datetime value %r", value, exc_info=True)
        return None


def parse_cert_subject_string(subject: str) -> Generator[tuple[str, str], None, None]:
    status = 0
    status_space_before_key = -1
    status_key = 0
    status_equal = 1
    status_space_after_equal = 2
    status_value_wo_quotes = 3
    status_value_wo_quotes_protected = 4
    status_value_w_quotes = 5
    status_value_w_quotes_protected = 6
    curkey = []
    curvalue = []
    for char in subject:
        if status == status_space_before_key:
            # reading space before the key
            if char == " ":
                continue
            curkey.append(char)
            status = status_key
        elif status == status_key:
            # reading key
            if char == " ":
                status = status_equal
                continue
            if char == "=":
                status = status_space_after_equal
                continue
            curkey.append(char)
        elif status == status_equal:
            # reading '='
            if char != "=":
                return
            status = status_space_after_equal
        elif status == status_space_after_equal:
            # reading space after '='
            if char == " ":
                continue
            # reading beginning of value
            if char == '"':
                status = status_value_w_quotes
                continue
            curvalue.append(char)
            status = status_value_wo_quotes
        elif status == status_value_wo_quotes:
            # reading value without quotes
            if char == ",":
                yield "".join(curkey), "".join(curvalue)
                curkey = []
                curvalue = []
                status = status_space_before_key
                continue
            if char == "\\":
                status = status_value_wo_quotes_protected
                continue
            curvalue.append(char)
        elif status == status_value_wo_quotes_protected:
            curvalue.append(char)
            status = status_value_wo_quotes
        elif status == status_value_w_quotes:
            # reading value with quotes
            if char == '"':
                status = status_value_wo_quotes
                continue
            if char == "\\":
                status = status_value_w_quotes_protected
                continue
            curvalue.append(char)
        elif status == status_value_w_quotes_protected:
            curvalue.append(char)
            status = status_value_w_quotes
    yield "".join(curkey), "".join(curvalue)


def _get_san_via_openssl_cli(cert: bytes) -> list[str] | None:
    """Fallback subjectAltName extraction for a DER certificate, using the
    ``openssl`` CLI's own text renderer instead of ``cryptography``'s
    strict ASN.1 parser.

    The pyOpenSSL-based ``get_cert_info()`` normally gets typed SAN
    entries through ``X509.to_cryptography()``, which re-parses the
    certificate with ``cryptography``'s stricter parser and can reject
    certificates that OpenSSL -- and the ``openssl`` CLI, which links
    the same C library -- tolerate (see the comment on that call);
    rendering the parsed entries (``_format_san_general_name()``) can
    also fail on an exotic ``GeneralName``. In both cases, this
    function reuses the ``_CERTINFOS_EXT_SAN`` regexp (already used by
    the openssl-CLI-only implementation of ``get_cert_info()`` below,
    for when pyOpenSSL is not installed at all) against the CLI's own
    rendering of the certificate, so neither a stricter
    ``cryptography`` parser nor a rendering failure silently degrades
    subjectAltName extraction. Returns an empty list if the CLI parses
    the certificate but reports no SAN extension, and ``None`` if the
    CLI cannot make sense of the certificate either -- the caller uses
    the difference to pick the log severity.

    """
    try:
        with subprocess.Popen(
            [config.OPENSSL_CMD, "x509", "-noout", "-text", "-inform", "DER"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:
            assert proc.stdin is not None
            assert proc.stdout is not None
            proc.stdin.write(cert)
            proc.stdin.close()
            text = proc.stdout.read()
    except Exception:
        LOGGER.info(
            "Cannot run %r to fall back on subjectAltName parsing",
            config.OPENSSL_CMD,
            exc_info=True,
        )
        return None
    if proc.returncode:
        return None
    match = _CERTINFOS_EXT_SAN.search(text)
    if match is None:
        return []
    try:
        return match.group("san").decode().split(", ")
    except Exception:
        LOGGER.info(
            "Cannot decode subjectAltName from %r output",
            config.OPENSSL_CMD,
            exc_info=True,
        )
        return None


_PUBKEY_RSA_INFOS = re.compile(
    # Unlike ``_CERTINFOS`` (matched against ``openssl x509 -text``
    # output, which always has preceding Issuer/Subject/... lines),
    # this is matched against ``openssl pkey -pubin -text`` output,
    # where ``Public-Key:`` is the very first line -- hence ``^``
    # rather than a leading ``\n``.
    b"^ *"
    b"(?:RSA )?Public-Key: \\([0-9]+ bit\\)"
    b"\n *"
    b"Modulus: *\n(?P<modulus>[\\ 0-9a-f:\n]+)"
    b"\n *"
    b"Exponent: (?P<exponent>[0-9]+) .*"
    b"(?:\n|$)"
)


def _get_pubkey_pem_via_openssl_cli(cert: bytes) -> bytes | None:
    """Fetch a certificate's public key as a PEM-encoded
    SubjectPublicKeyInfo block, using the ``openssl`` CLI, bypassing
    ``PKey.to_cryptography_key()`` (and, transitively,
    ``cryptography``'s key-loading code) entirely.

    ``get_cert_info()`` normally gets the raw public key bytes (used
    for ``pubkey["raw"]`` and the ``pubkey["md5"/"sha1"/"sha256"]``
    hashes, for every key type) and, for RSA keys, the
    ``pubkey["exponent"/"modulus"]`` numbers, through
    ``PKey.to_cryptography_key()``. That bridge re-serializes the key
    pyOpenSSL already parsed back to DER, then re-parses *that* DER
    through ``cryptography``'s own key-loading code -- a second,
    independent parser that can reject an encoding OpenSSL itself
    tolerates (``cryptography`` has, for example, announced rejecting
    non-canonical ``BIT STRING`` unused-bits encodings in a future
    release, having silently accepted them before). When that bridge
    fails, this function re-derives the same SubjectPublicKeyInfo PEM
    block directly via ``openssl x509 -pubkey``, which never touches
    ``cryptography``; ``_get_pubkey_der_from_pem()`` and
    ``_get_rsa_numbers_via_openssl_cli()`` below turn that PEM block
    into the same shapes ``PKey.to_cryptography_key()`` would have
    produced. Returns ``None`` if the CLI cannot make sense of the
    certificate.

    """
    try:
        with subprocess.Popen(
            [config.OPENSSL_CMD, "x509", "-noout", "-pubkey", "-inform", "DER"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:
            assert proc.stdin is not None
            assert proc.stdout is not None
            proc.stdin.write(cert)
            proc.stdin.close()
            # typeshed types ``Popen.stdout`` as ``IO[Any]``; pin the
            # payload type so the ``return pem`` below is not ``Any``.
            pem: bytes = proc.stdout.read()
    except Exception:
        LOGGER.info(
            "Cannot run %r to fall back on public key extraction",
            config.OPENSSL_CMD,
            exc_info=True,
        )
        return None
    if not pem.startswith(b"-----BEGIN PUBLIC KEY-----"):
        LOGGER.info("Unexpected public key output from %r: %r", config.OPENSSL_CMD, pem)
        return None
    return pem


def _get_pubkey_der_from_pem(pubkey_pem: bytes) -> bytes | None:
    """Decode a PEM-encoded public key block (as produced by
    ``_get_pubkey_pem_via_openssl_cli()``) to raw DER bytes, without
    involving ``cryptography`` in any way. Returns ``None`` if the PEM
    block cannot be decoded.

    """
    lines = pubkey_pem.splitlines()
    if len(lines) < 3:
        return None
    try:
        return decode_b64(b"".join(lines[1:-1]))
    except Exception:
        LOGGER.info("Cannot decode public key PEM block %r", pubkey_pem, exc_info=True)
        return None


def _get_rsa_numbers_via_openssl_cli(pubkey_pem: bytes) -> tuple[int, int] | None:
    """Extract the ``(exponent, modulus)`` pair of a PEM-encoded RSA
    public key (as produced by ``_get_pubkey_pem_via_openssl_cli()``)
    using the ``openssl`` CLI, bypassing
    ``PKey.to_cryptography_key().public_numbers()`` (and,
    transitively, ``cryptography``'s key-loading code) entirely; see
    ``_get_pubkey_pem_via_openssl_cli()`` for why that bridge can
    fail. Returns ``None`` if the CLI cannot make sense of the key,
    or if it is not an RSA key (its ``-text`` rendering then has no
    ``Modulus``/``Exponent`` fields, e.g. for EC keys).

    """
    try:
        with subprocess.Popen(
            [config.OPENSSL_CMD, "pkey", "-pubin", "-noout", "-text"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:
            assert proc.stdin is not None
            assert proc.stdout is not None
            proc.stdin.write(pubkey_pem)
            proc.stdin.close()
            text = proc.stdout.read()
    except Exception:
        LOGGER.info(
            "Cannot run %r to fall back on RSA key numbers extraction",
            config.OPENSSL_CMD,
            exc_info=True,
        )
        return None
    match = _PUBKEY_RSA_INFOS.search(text)
    if match is None:
        return None
    try:
        exponent = int(match.group("exponent").decode())
        modulus = int(
            match.group("modulus")
            .decode()
            .replace(" ", "")
            .replace(":", "")
            .replace("\n", ""),
            16,
        )
    except Exception:
        LOGGER.info(
            "Cannot parse RSA key numbers from %r output",
            config.OPENSSL_CMD,
            exc_info=True,
        )
        return None
    return exponent, modulus


if USE_PYOPENSSL:

    def _parse_subject(subject: osslc.X509Name) -> tuple[str, dict[str, str]]:
        """Parses an X509Name object (from pyOpenSSL module) and returns a
        text and a dict suitable for use by get_cert_info().

        """
        components = []
        for k, v in subject.get_components():
            k = printable(k).decode()
            v = printable(v).decode()
            k = _CERTKEYS.get(k, k)
            components.append((k, v))
        return "/".join(f"{kv[0]}={kv[1]}" for kv in components), dict(components)

    def _format_san_general_name(name: "_x509.GeneralName") -> str:
        """Format a single ``cryptography.x509`` ``GeneralName`` (one
        entry of a ``SubjectAlternativeName`` extension) the same way
        ``str(<pyOpenSSL X509Extension>)`` used to render it -- the
        OpenSSL CLI ``v2i_GENERAL_NAME`` form, e.g. ``DNS:...``,
        ``IP Address:...``, ``email:...``, ``URI:...``.

        Pinned by ``CertExtensionFormatTests`` in
        ``tests/tests_no_backend.py``. Mirrors RFC 5280 4.2.1.6
        ``GeneralName`` choices.
        """
        if isinstance(name, _x509.DNSName):
            return f"DNS:{name.value}"
        if isinstance(name, _x509.IPAddress):
            return f"IP Address:{name.value}"
        if isinstance(name, _x509.RFC822Name):
            return f"email:{name.value}"
        if isinstance(name, _x509.UniformResourceIdentifier):
            return f"URI:{name.value}"
        if isinstance(name, _x509.DirectoryName):
            return f"DirName:{name.value.rfc4514_string()}"
        if isinstance(name, _x509.RegisteredID):
            return f"Registered ID:{name.value.dotted_string}"
        if isinstance(name, _x509.OtherName):
            return f"othername:{name.type_id.dotted_string}"
        return str(name)

    def _modulus_to_str(modulus: int) -> str:
        """Render an RSA modulus as a decimal string, raising the
        interpreter's int<->str conversion digit limit (a CPython
        3.11+ DoS mitigation, see ``sys.set_int_max_str_digits()``) on
        demand for keys long enough to hit it.
        """
        try:
            return str(modulus)
        except ValueError as exc:
            try:
                sys.set_int_max_str_digits(0)
            except AttributeError:
                raise exc from exc
            return str(modulus)

    def get_cert_info(cert: bytes) -> dict[str, Any]:
        """Extract info from a certificate (hash values, issuer, subject,
            algorithm) in an handy-to-index-and-query form.

        This version relies on the pyOpenSSL module.

        """
        result: dict[str, Any] = {
            hashtype: hashlib.new(hashtype, cert).hexdigest()
            for hashtype in ["md5", "sha1", "sha256"]
        }
        try:
            data = osslc.load_certificate(osslc.FILETYPE_ASN1, cert)
        except osslc.Error:
            LOGGER.warning("Cannot load certificate", exc_info=True)
            return result
        result["subject_text"], result["subject"] = _parse_subject(data.get_subject())
        result["issuer_text"], result["issuer"] = _parse_subject(data.get_issuer())
        # ``X509.get_extension(i)`` was deprecated in pyOpenSSL 23.3
        # and removed in pyOpenSSL 26.x; route the lookup through
        # ``cryptography`` instead via the ``X509.to_cryptography``
        # bridge (available since pyOpenSSL 17.1). The bridge re-parses
        # the DER through ``cryptography``'s strict ASN.1 parser, which
        # rejects malformed (but real-world-observed) certificates that
        # pyOpenSSL's looser parser used to tolerate -- e.g.
        # ``InvalidVersion: 3 is not a valid X509 version``,
        # ``ValueError: error parsing asn1 value: ParseError ...
        # Time::UtcTime``, ``BasicConstraints::ca`` ``EncodedDefault``,
        # ``DuplicateExtension``, and (today only a suppressed
        # deprecation warning -- see the ``warnings.filterwarnings()``
        # call above) a non-positive serial number. Catch broadly
        # here: a failure of SAN extraction must not skip the pubkey /
        # serial / dates block below (downstream consumers, notably
        # ``ivre getmoduli``, rely on ``result["pubkey"]["exponent"]``
        # being populated even for not-quite-spec-compliant certs), and
        # fall back to ``_get_san_via_openssl_cli()`` so that a
        # stricter future ``cryptography`` release does not silently
        # drop SAN extraction for these certificates (pinned by
        # ``test_get_cert_info_san_survives_non_positive_serial`` and
        # ``test_get_cert_info_falls_back_to_openssl_cli_for_san`` in
        # ``tests/tests_no_backend.py``).
        san_ext = None
        try:
            san_ext = data.to_cryptography().extensions.get_extension_for_class(
                _x509.SubjectAlternativeName
            )
        except _x509.ExtensionNotFound:
            pass
        except Exception as exc:
            # This is an expected, handled condition on real-world
            # (occasionally adversarial) certificates: run the CLI
            # fallback first, then log a single line stating the
            # outcome (the recovered subjectAltName value, an empty
            # list meaning the certificate has none) -- reserving
            # WARNING and the traceback for the case where the
            # ``openssl`` CLI could not parse the certificate either.
            san = _get_san_via_openssl_cli(cert)
            if san is None:
                LOGGER.warning(
                    "Cannot parse certificate via cryptography for SAN "
                    "lookup: %r, and the openssl CLI fallback failed too",
                    result["subject_text"],
                    exc_info=True,
                )
            else:
                LOGGER.info(
                    "Cannot parse certificate via cryptography for SAN "
                    "lookup: %r (%s: %s); subjectAltName via the "
                    "openssl CLI: %r",
                    result["subject_text"],
                    type(exc).__name__,
                    exc,
                    san,
                )
                if san:
                    result["san"] = san
        if san_ext is not None:
            try:
                result["san"] = [_format_san_general_name(gn) for gn in san_ext.value]
            except Exception:
                LOGGER.warning(
                    "Cannot decode subjectAltName %r for %r",
                    san_ext,
                    result["subject_text"],
                    exc_info=True,
                )
                # Rendering the entries ``cryptography`` parsed can
                # fail independently of the parse itself; the CLI
                # fallback renders the extension with ``openssl``'s
                # own code, so try it here too (pinned by
                # ``test_get_cert_info_falls_back_to_openssl_cli_when_san_rendering_fails``
                # in ``tests/tests_no_backend.py``).
                san = _get_san_via_openssl_cli(cert)
                if san:
                    result["san"] = san
        result["self_signed"] = result["issuer_text"] == result["subject_text"]
        try:
            not_before = _parse_datetime(data.get_notBefore())
        except ValueError:
            not_before = None
        try:
            not_after = _parse_datetime(data.get_notAfter())
        except ValueError:
            not_after = None
        if not_before is not None:
            result["not_before"] = not_before
            if not_after is not None:
                result["not_after"] = not_after
                lifetime = not_after - not_before
                result["lifetime"] = int(lifetime.total_seconds())
        elif not_after is not None:
            result["not_after"] = not_after
        result["serial_number"] = str(data.get_serial_number())
        result["version"] = data.get_version()
        result["signature_algorithm"] = data.get_signature_algorithm().decode()
        result["pubkey"] = {}
        pubkey = data.get_pubkey()
        pubkeytype = pubkey.type()
        result["pubkey"]["type"] = _CERTKEYTYPES.get(pubkeytype, pubkeytype)
        result["pubkey"]["bits"] = pubkey.bits()
        # ``PKey.to_cryptography_key()`` (both call sites below) has
        # the exact same "two independent parsers can diverge" issue
        # as ``X509.to_cryptography()`` above: it re-serializes the
        # key pyOpenSSL already parsed back to DER, then re-parses
        # that DER through ``cryptography``'s own key-loading code,
        # which can reject an encoding OpenSSL tolerates. Fall back to
        # ``openssl pkey``/``openssl x509 -pubkey`` (never touching
        # ``cryptography``) so ``result["pubkey"]`` -- notably
        # ``exponent``/``modulus``, which ``ivre getmoduli`` requires,
        # and the ``md5``/``sha1``/``sha256`` hashes used by
        # ``searchcert()``'s pubkey-hash filters -- stays populated
        # instead of aborting the whole function (see
        # ``test_get_cert_info_pubkey_survives_to_cryptography_key_failure``
        # in ``tests/tests_no_backend.py``).
        pubkey_pem_via_cli: bytes | None = None
        pubkey_pem_via_cli_fetched = False
        if pubkeytype == 6:
            # RSA
            try:
                numbers = pubkey.to_cryptography_key().public_numbers()
                exponent: int | None = numbers.e
                modulus: int | None = numbers.n
            except Exception:
                LOGGER.info(
                    "Cannot parse RSA key numbers via cryptography for %r",
                    result["subject_text"],
                    exc_info=True,
                )
                pubkey_pem_via_cli = _get_pubkey_pem_via_openssl_cli(cert)
                pubkey_pem_via_cli_fetched = True
                rsa_numbers = (
                    None
                    if pubkey_pem_via_cli is None
                    else _get_rsa_numbers_via_openssl_cli(pubkey_pem_via_cli)
                )
                if rsa_numbers is None:
                    exponent = modulus = None
                else:
                    exponent, modulus = rsa_numbers
            if exponent is not None:
                result["pubkey"]["exponent"] = exponent
            if modulus is not None:
                result["pubkey"]["modulus"] = _modulus_to_str(modulus)
        try:
            pubkey_der: bytes | None = pubkey.to_cryptography_key().public_bytes(
                Encoding.DER,
                PublicFormat.SubjectPublicKeyInfo,
            )
        except Exception:
            LOGGER.info(
                "Cannot re-encode public key via cryptography for %r",
                result["subject_text"],
                exc_info=True,
            )
            if not pubkey_pem_via_cli_fetched:
                pubkey_pem_via_cli = _get_pubkey_pem_via_openssl_cli(cert)
            pubkey_der = (
                None
                if pubkey_pem_via_cli is None
                else _get_pubkey_der_from_pem(pubkey_pem_via_cli)
            )
        if pubkey_der is not None:
            for hashtype in ["md5", "sha1", "sha256"]:
                result["pubkey"][hashtype] = hashlib.new(
                    hashtype, pubkey_der
                ).hexdigest()
            result["pubkey"]["raw"] = encode_b64(pubkey_der).decode()
        return result

else:

    def get_cert_info(cert: bytes) -> dict[str, Any]:
        """Extract info from a certificate (hash values, issuer, subject,
            algorithm) in an handy-to-index-and-query form.

        This version parses the output of "openssl x509 -text" command line,
        and is a fallback when pyOpenSSL cannot be imported.

        """
        result: dict[str, Any] = {
            hashtype: hashlib.new(hashtype, cert).hexdigest()
            for hashtype in ["md5", "sha1", "sha256"]
        }
        with subprocess.Popen(
            [
                config.OPENSSL_CMD,
                "x509",
                "-noout",
                "-text",
                "-inform",
                "DER",
                "-pubkey",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:
            assert proc.stdin is not None
            assert proc.stdout is not None
            proc.stdin.write(cert)
            proc.stdin.close()
            data, pubkey = proc.stdout.read().split(b"-----BEGIN PUBLIC KEY-----")
        for expr in _CERTINFOS:
            match = expr.search(data)
            if match is not None:
                break
        else:
            LOGGER.info(
                "Cannot parse certificate %r - no matching expression in %r",
                cert,
                data,
            )
            return result
        for field, fdata in match.groupdict().items():
            try:
                fdata_str = fdata.decode()
                if field in ["issuer", "subject"]:
                    flddata = [
                        (_CERTKEYS.get(key, key), value)
                        for key, value in parse_cert_subject_string(fdata_str)
                    ]
                    # replace '.' by '_' in keys to produce valid JSON
                    result[field] = {
                        key.replace(".", "_"): value for key, value in flddata
                    }
                    result[f"{field}_text"] = "/".join(
                        f"{item[0]}={item[1]}" for item in flddata
                    )
                elif field in ["bits", "exponent"]:
                    result[field] = int(fdata_str)
                elif field == "modulus":
                    result[field] = str(
                        int(
                            fdata_str.replace(" ", "")
                            .replace(":", "")
                            .replace("\n", ""),
                            16,
                        )
                    )
                elif field in ["not_before", "not_after"]:
                    try:
                        result[field] = datetime.datetime.strptime(
                            fdata_str,
                            "%b %d %H:%M:%S %Y %Z",
                        )
                    except ValueError:
                        result[field] = datetime.datetime.strptime(
                            " ".join(fdata_str.split(None, 4)[:4]),
                            "%b %d %H:%M:%S %Y",
                        )
                else:
                    result[field] = fdata_str
            except Exception:
                LOGGER.info(
                    "Error when parsing certificate %r with field %r (value %r)",
                    cert,
                    field,
                    fdata,
                    exc_info=True,
                )
        result["self_signed"] = result["issuer_text"] == result["subject_text"]
        if "not_before" in result and "not_after" in result:
            lifetime = result["not_after"] - result["not_before"]
            result["lifetime"] = int(lifetime.total_seconds())
        san = _CERTINFOS_EXT_SAN.search(data)
        if san is not None:
            try:
                result["san"] = san.groups()[0].decode().split(", ")
            except Exception:
                LOGGER.info(
                    "Cannot parse subjectAltName in certificate %r", cert, exc_info=True
                )
        result["pubkey"] = {}
        for fld in ["modulus", "exponent", "bits"]:
            if fld in result:
                result["pubkey"][fld] = result.pop(fld)
        if "type" in result:
            pubkeytype = result.pop("type")
            result["pubkey"]["type"] = PUBKEY_TYPES.get(pubkeytype, pubkeytype)
        pubkey = decode_b64(b"".join(pubkey.splitlines()[1:-1]))
        for hashtype in ["md5", "sha1", "sha256"]:
            result["pubkey"][hashtype] = hashlib.new(hashtype, pubkey).hexdigest()
        result["pubkey"]["raw"] = encode_b64(pubkey).decode()
        return result


# https://stackoverflow.com/a/26348624
@functools.total_ordering
class MinValue:
    def __le__(self, other: Any) -> bool:
        return True

    def __eq__(self, other: Any) -> bool:
        return self is other


MIN_VALUE = MinValue()


def key_sort_none(value: Any | None) -> Any:
    """This function can be used as `key=` argument for sorted() and
    .sort(), in order to sort values that can be of a certain type (e.g.,
    str), or None, so that None is always lower.

    We just need to replace None with MIN_VALUE, which is an object that
    happily compares with anything, and is lower than anything.

    """
    if value is None:
        return MIN_VALUE
    return value


def ptr2addr(ptr: str) -> str | None:
    """
    Returns the IP address (v4 or v6) represented by the given PTR,
    None if the string does not seem to be a PTR
    """
    if ptr.endswith(".in-addr.arpa"):
        return ".".join(reversed(ptr.split(".")[:4]))
    if ptr.endswith(".ip6.arpa"):
        return int2ip6(int(ptr[:-9].replace(".", "")[::-1], 16))
    return None


def is_ptr(ptr: str) -> bool:
    """
    Check whether the given string is a PTR
    """
    return ptr.endswith(".in-addr.arpa") or ptr.endswith(".ip6.arpa")


def deep_sort_dict_list(elt: dict) -> None:
    """
    Deep sort the list values inside a dictionary.
    elt must be a dictionary
    Notice: It does not sort nested lists.
    """
    for value in elt.values():
        if isinstance(value, list):
            value.sort()
        elif isinstance(value, dict):
            deep_sort_dict_list(value)


_SCHEMES_PORTS = {"ftp": 21, "http": 80, "https": 443}


def parse_hostport(host: str, default_port: int | None = None) -> tuple[str, int]:
    if host.startswith("["):
        try:
            mark = host.index("]")
        except ValueError as exc:
            raise ValueError("Bad netloc in URL") from exc
        port = host[mark + 1 :]
        host = host[1:mark]
        if not port:
            if default_port is None:
                raise ValueError("Bad scheme in URL")
            return host, default_port
        if not port.startswith(":"):
            raise ValueError("Bad netloc in URL")
        try:
            return host, int(port[1:])
        except ValueError as exc:
            raise ValueError("Bad netloc in URL") from exc
    if ":" in host:
        host, port = host.split(":", 1)
        try:
            return host, int(port)
        except ValueError as exc:
            raise ValueError("Bad netloc in URL") from exc
    if default_port is None:
        raise ValueError("Bad scheme in URL")
    return host, default_port


def url2hostport(url: str) -> tuple[str, int]:
    url_p = urlparse(url)
    return parse_hostport(url_p.netloc, default_port=_SCHEMES_PORTS.get(url_p.scheme))


def key_sort_dom(domain: str) -> list[str]:
    """Takes a host / domain name and returns the list of the labels,
    reversed, so that it can be used by sorted() / .sort()

    """
    return domain.strip().split(".")[::-1]


def key_sort_dom_addr(value: str) -> list[str]:
    """Takes a host / domain name or an IP address and returns the list of
    the labels, reversed, for a name and a list containing the IP
    address as an hex string for an address so that it can be used by
    sorted() / .sort()

    """
    value = value.strip()
    if IPADDR.search(value):
        if ":" in value:
            return [encode_hex(ip2bin(value)).decode()]
        # IPv4 addresses before IPv6
        return [f"00000000000000000000000000000000{ip2int(value):08x}"]
    if NETADDR.search(value):
        addr, mask = value.split("/", 1)
        if ":" in addr:
            return [encode_hex(ip2bin(addr)).decode(), mask]
        # IPv4 addresses before IPv6
        return [f"00000000000000000000000000000000{ip2int(addr):08x}", mask]
    return value.strip().split(".")[::-1]


def download_if_newer(
    url: str,
    outfile: str,
    processor: Callable[[BinaryIO, BinaryIO], None] | None = None,
) -> bool:
    """Fetches `url` to `outfile`, if the source is newer than `outfile`,
    using an If-Modified-Since: header.

    Return True if the file has been downloaded, False otherwise.

    """
    if processor is None:
        processor = shutil.copyfileobj
    assert processor is not None
    opener = build_opener()
    opener.addheaders = [("User-Agent", f"IVRE/{VERSION} +https://ivre.rocks/")]
    try:
        outstat = os.stat(outfile)
    except FileNotFoundError:
        pass
    else:
        opener.addheaders.append(
            (
                "If-Modified-Since",
                time.strftime(
                    "%a, %d %b %Y %H:%M:%S GMT", time.gmtime(outstat.st_mtime)
                ),
            )
        )
    file_opened = False
    try:
        # attempt to remove the file only if it has been open()ed by
        # us
        with opener.open(url) as udesc:
            # make sure opener.open(url) works before opening the file
            with open(outfile, "wb") as wdesc:
                file_opened = True
                processor(udesc, wdesc)
    except HTTPError as exc:
        if exc.status == 304:
            LOGGER.debug("Won't download %s: our copy is up-to-date", url)
            return False
        LOGGER.error("Cannot download %s [%s]", url, exc)
    except URLError as exc:
        LOGGER.error("Cannot download %s [%s]", url, exc)
    except Exception as exc:
        LOGGER.error("Error processing %s [%s]", url, exc)
        if file_opened:
            try:
                os.unlink(outfile)
            except FileNotFoundError:
                pass
        raise
    return True


def generic_ipaddr_extractor(fdesc: BinaryIO) -> Generator[str, None, None]:
    expr = re.compile(f"(?:^|\\W){IPADDR.pattern[1:-1]}(?:$|\\W)")
    for line in fdesc:
        for m in expr.finditer(line.decode()):
            yield from m.groups()


def generic_processor(
    extractor: Callable[[BinaryIO], Generator[str, None, None]],
    infd: BinaryIO,
    outfd: BinaryIO,
) -> None:
    outfd.writelines(
        f"{addr}\n".encode() for addr in sorted(extractor(infd), key=key_sort_dom_addr)
    )


T = TypeVar("T")


def _fix_range(start: str, stop: str, label: T) -> tuple[int, int, T]:
    return (
        ip2int(start) if ":" in start else ip2int(f"::ffff:{start}"),
        ip2int(stop) if ":" in stop else ip2int(f"::ffff:{stop}"),
        label,
    )


def make_range_tables(
    ranges: Iterable[tuple[str, str, T]],
) -> list[tuple[int, T | None]]:
    ranges_sorted: list[tuple[int, int, T]] = sorted(
        (_fix_range(start, stop, label) for start, stop, label in ranges), reverse=True
    )
    result: list[tuple[int, T | None]] = []
    prev = 0
    while ranges_sorted:
        start, stop, label = ranges_sorted.pop()
        if start > prev:
            result.append((start - 1, None))
        result.append((stop, label))
        prev = stop
    return result
