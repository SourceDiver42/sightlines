rule Sightlines_tlsh_568248f7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-568248f7"
        date = "2026-12-07"
        campaign = "tlsh-568248f7"
        family = ""
        hash = "3aa7b7ac88545377b7195819a1bda1c6647c43464386b84448f94f3ff18b6954"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-568248f7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "        # In Python 3.13+ ssl.create_default_context() sets VERIFY_X509_PARTIAL_CHAIN" ascii
        $s1 = "    return bool(_IPV4_RE.match(hostname) or _BRACELESS_IPV6_ADDRZ_RE.match(hostname))" ascii
        $s2 = "        ``ssl.VERIFY_X509_PARTIAL_CHAIN`` and ``ssl.VERIFY_X509_STRICT`` for Python 3.13+." ascii
        $s3 = "    # check_hostname=True, verify_mode=NONE/OPTIONAL." ascii
        $s4 = "        sslkeylogfile = os.path.expandvars(os.environ.get(\"SSLKEYLOGFILE\"))" ascii
        $s5 = "    if cert_reqs == ssl.CERT_REQUIRED and not IS_PYOPENSSL:" ascii
        $s6 = "            # keep the maximum version to be it's default value: 'TLSVersion.MAXIMUM_SUPPORTED'" ascii
        $s7 = "# Mapping from 'ssl.PROTOCOL_TLSX' to 'TLSVersion.X'" ascii
        $s8 = "    if HAS_NEVER_CHECK_COMMON_NAME and not _is_has_never_check_common_name_reliable(" ascii
        $s9 = "    hashfunc = HASHFUNC_MAP.get(digest_length)" ascii
        $s10 = "    # Enable post-handshake authentication for TLS 1.3, see GH #1634. PHA is" ascii
        $s11 = "        Not recommended to set to anything other than 'ssl.TLSVersion.MAXIMUM_SUPPORTED' which is th" ascii
    condition:
        filesize < 1048576 and 12 of them
}
