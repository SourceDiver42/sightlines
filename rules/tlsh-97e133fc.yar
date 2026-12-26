rule Sightlines_tlsh_97e133fc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-97e133fc"
        date = "2026-12-07"
        campaign = "tlsh-97e133fc"
        family = ""
        hash = "0e4559c737914d4f8f941dca9ecfaf6caec6792258302bffec7b8b41dae3c71a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-97e133fc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    DECODER_ERROR_CLASSES: tuple[type[Exception], ...] = (IOError, zlib.error)" ascii
        $s1 = "        `RFC 8529 Section 8.1 <https://www.rfc-editor.org/rfc/rfc8259#section-8.1>`_." ascii
        $s2 = "    Backwards-compatible with :class:`http.client.HTTPResponse` but the response ``body`` is" ascii
        $s3 = "        self._obj = zlib.decompressobj(16 + zlib.MAX_WBITS)" ascii
        $s4 = "        self.buffer: typing.Deque[bytes | memoryview[bytes]] = collections.deque()" ascii
        $s5 = "    def get_redirect_location(self) -> str | None | typing.Literal[False]:" ascii
        $s6 = "    def _error_catcher(self) -> typing.Generator[None]:" ascii
        $s7 = "    def decompress(self, data: bytes, max_length: int = -1) -> bytes:" ascii
        $s8 = "    # According to RFC 9110 section 8.4.1.3, recipients should" ascii
        $s9 = "from ._base_connection import _TYPE_BODY" ascii
        $s10 = "    Extra parameters for behaviour not present in :class:`http.client.HTTPResponse`:" ascii
        $s11 = "        self._state = GzipDecoderState.FIRST_MEMBER" ascii
    condition:
        filesize < 1048576 and 12 of them
}
