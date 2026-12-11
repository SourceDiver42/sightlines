rule Sightlines_tlsh_86f1d01a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-86f1d01a"
        date = "2026-12-07"
        campaign = "tlsh-86f1d01a"
        family = ""
        hash = "668b37ab12835bdf8643a695a9f050551339b280742231f163fc575a925a1532"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-86f1d01a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "from .util import SKIP_HEADER, SKIPPABLE_HEADERS, connection, ssl_" ascii
        $s1 = "class _WrappedAndVerifiedSocket(typing.NamedTuple):" ascii
        $s2 = "            # https://github.com/python/cpython/commit/23aef575c7629abcd4aaf028ebd226fb41a4b3c8" ascii
        $s3 = "            # and https://github.com/python/cpython/commit/6fbc61070fda2ffb8889e77e3b24bca4249ab4d1" ascii
        $s4 = "            # https://github.com/python/cpython/commit/0d4026432591d43185568dd31cef6a034c4b9261" ascii
        $s5 = "    default_port: typing.ClassVar[int] = port_by_scheme[\"http\"]  # type: ignore[misc]" ascii
        $s6 = "      Nagle's algorithm (sets TCP_NODELAY to 1) unless the connection is behind a proxy." ascii
        $s7 = "        elif to_str(header.lower()) not in SKIPPABLE_HEADERS:" ascii
        $s8 = "                f\"urllib3.util.SKIP_HEADER only supports '{skippable_headers}'\"" ascii
        $s9 = "from http.client import HTTPException as HTTPException  # noqa: F401" ascii
        $s10 = "            cert: _TYPE_PEER_CERT_RET_DICT = ssl_sock.getpeercert()  # type: ignore[assignment]" ascii
        $s11 = "from .util.timeout import _DEFAULT_TIMEOUT, _TYPE_TIMEOUT, Timeout" ascii
    condition:
        filesize < 1048576 and 12 of them
}
