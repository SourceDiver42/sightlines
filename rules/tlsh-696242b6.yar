rule Sightlines_tlsh_696242b6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-696242b6"
        date = "2026-12-07"
        campaign = "tlsh-696242b6"
        family = ""
        hash = "0fdc26b67d1ecc42b0cab3972f20bb07284d783f4dc318394fe8b99098c42925"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-696242b6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "        allowed_methods: typing.Collection[str] | None = DEFAULT_ALLOWED_METHODS," ascii
        $s1 = "    RETRY_AFTER_STATUS_CODES = frozenset([413, 429, 503])" ascii
        $s2 = "# For backwards compatibility (equivalent to pre-v1.9):" ascii
        $s3 = "    DEFAULT_RETRY_AFTER_MAX: typing.Final[int] = 21600" ascii
        $s4 = "class RequestHistory(typing.NamedTuple):" ascii
        $s5 = "        response = http.request(\"GET\", \"https://example.com/\", retries=Retry(10))" ascii
        $s6 = "        Retry-After headers. Defaults to :attr:`Retry.DEFAULT_RETRY_AFTER_MAX`." ascii
        $s7 = "    DEFAULT_REMOVE_HEADERS_ON_REDIRECT = frozenset(" ascii
        $s8 = "        # Whitespace: https://tools.ietf.org/html/rfc7230#section-3.2.4" ascii
        $s9 = "        seconds. For example, if the backoff_factor is 0.1, then :func:`Retry.sleep` will" ascii
        $s10 = "        response = http.request(\"GET\", \"https://example.com/\", retries=False)" ascii
        $s11 = "        same state). See :attr:`Retry.DEFAULT_ALLOWED_METHODS`." ascii
    condition:
        filesize < 1048576 and 12 of them
}
