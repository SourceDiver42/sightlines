rule Sightlines_tlsh_a3a4218a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a3a4218a"
        date = "2026-12-07"
        campaign = "tlsh-a3a4218a"
        family = ""
        hash = "657fd02343b2586bbd138a4ec0f03ceeb7610c2712f96ac54f28a708bf7d079c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a3a4218a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    if sample[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):" ascii
        $s1 = "    re.split(r\",\\s*\", make_headers(accept_encoding=True)[\"accept-encoding\"])" ascii
        $s2 = "_null = \"\\x00\".encode(\"ascii\")  # encoding to ASCII for Python 3" ascii
        $s3 = "    if sample in (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE):" ascii
        $s4 = "        # Assume UTF-8 based on RFC 4627: https://www.ietf.org/rfc/rfc4627.txt since the charset was" ascii
        $s5 = "        validator = _HEADER_VALIDATORS_BYTE[header_validator_index]" ascii
        $s6 = "        validator = _HEADER_VALIDATORS_STR[header_validator_index]" ascii
        $s7 = "    ipaddr = struct.unpack(\"=L\", socket.inet_aton(ip))[0]" ascii
        $s8 = "            proxyEnable = int(winreg.QueryValueEx(internetSettings, \"ProxyEnable\")[0])" ascii
        $s9 = "    network = struct.unpack(\"=L\", socket.inet_aton(netaddr))[0] & netmask" ascii
        $s10 = "    netmask = struct.unpack(\"=L\", socket.inet_aton(dotted_netmask(int(bits))))[0]" ascii
        $s11 = "            proxyOverride = winreg.QueryValueEx(internetSettings, \"ProxyOverride\")[0]" ascii
    condition:
        filesize < 1048576 and 12 of them
}
