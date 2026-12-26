rule Sightlines_tlsh_4dadab4c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-4dadab4c"
        date = "2026-12-22"
        campaign = "tlsh-4dadab4c"
        family = ""
        hash = "013f07604e22b6d3b0d2df6b88a92681fc45bb7997d5bf9db532d260494910aa"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-4dadab4c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  grep -q wscd.sh /proc/$OLD/cmdline 2>/dev/null && exit 0" ascii
        $s1 = "    cp -f wscd .src 2>/dev/null; chmod 777 .src 2>/dev/null" ascii
        $s2 = "if kill -0 \"$OLD\" 2>/dev/null; then" ascii
        $s3 = "read OLD < $P 2>/dev/null" ascii
        $s4 = "trap '' HUP" ascii
        $s5 = "P=wscd.pid" ascii
        $s6 = "  sleep 20" ascii
    condition:
        filesize < 1048576 and 7 of them
}
