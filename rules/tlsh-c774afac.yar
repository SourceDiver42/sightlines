rule Sightlines_tlsh_c774afac_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c774afac"
        date = "2026-12-07"
        campaign = "tlsh-c774afac"
        family = ""
        hash = "3e2feac2f765f37b4da6e8f5939a42a4ffe09b1964e017c5ad39407a0faa67f5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c774afac.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    util.ssl_.PROTOCOL_TLS_CLIENT: OpenSSL.SSL.SSLv23_METHOD,  # type: ignore[attr-defined]" ascii
        $s1 = "    util.ssl_.PROTOCOL_TLS: OpenSSL.SSL.SSLv23_METHOD,  # type: ignore[attr-defined]" ascii
        $s2 = "if hasattr(ssl, \"PROTOCOL_TLSv1_2\") and hasattr(OpenSSL.SSL, \"TLSv1_2_METHOD\"):" ascii
        $s3 = "if hasattr(ssl, \"PROTOCOL_TLSv1_1\") and hasattr(OpenSSL.SSL, \"TLSv1_1_METHOD\"):" ascii
        $s4 = "            if self.connection.get_shutdown() == OpenSSL.SSL.RECEIVED_SHUTDOWN:" ascii
        $s5 = "        self._maximum_version: int = ssl.TLSVersion.MAXIMUM_SUPPORTED" ascii
        $s6 = "    \"Monkey-patch urllib3 with PyOpenSSL-backed SSL-support.\"" ascii
        $s7 = "    ssl.TLSVersion.MAXIMUM_SUPPORTED: _OP_NO_SSLv2_OR_SSLv3," ascii
        $s8 = "def get_subj_alt_name(peer_cert: X509) -> list[tuple[str, str]]:" ascii
        $s9 = "    \"Undo monkey-patching by :func:`inject_into_urllib3`.\"" ascii
        $s10 = "        for name in map(_dnsname_to_stdlib, ext.get_values_for_type(x509.DNSName))" ascii
        $s11 = "        self._verify_flags: int = ssl.VERIFY_X509_TRUSTED_FIRST" ascii
    condition:
        filesize < 1048576 and 12 of them
}
