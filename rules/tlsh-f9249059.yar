rule Sightlines_tlsh_f9249059_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f9249059"
        date = "2026-12-07"
        campaign = "tlsh-f9249059"
        family = ""
        hash = "781d9e59fbbc5b3d5f9feaafaffa84fdd64071e724d8d72fed7435e4396f55b5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f9249059.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "- SOCKS5 with remote DNS (``proxy_url='socks5h://...``)" ascii
        $s1 = "- SOCKS5 with local DNS (``proxy_url='socks5://...``)" ascii
        $s2 = "class _TYPE_SOCKS_OPTIONS(typing.TypedDict):" ascii
        $s3 = "urllib3. This module supports SOCKS4, SOCKS4A (an extension of SOCKS4), and" ascii
        $s4 = "    proxy_url=\"socks5h://<username>:<password>@proxy-host\"" ascii
        $s5 = "    proxy_url=\"socks4a://<userid>@proxy-host\"" ascii
        $s6 = "            \"https://urllib3.readthedocs.io/en/latest/advanced-usage.html#socks-proxies\"" ascii
        $s7 = "SOCKS4 supports IPv4 and domain names with the SOCKS4A extension. SOCKS5" ascii
        $s8 = "# means the SOCKSHTTPSConnection will automatically be the correct type." ascii
        $s9 = "# urllib3/connection.py here because the HTTPSConnection will already have been" ascii
        $s10 = "When connecting to a SOCKS4 proxy the ``username`` portion of the ``proxy_url``" ascii
        $s11 = "            raise ValueError(f\"Unable to determine SOCKS version from {proxy_url}\")" ascii
    condition:
        filesize < 1048576 and 12 of them
}
