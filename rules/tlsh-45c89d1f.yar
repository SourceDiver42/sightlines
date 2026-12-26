rule Sightlines_tlsh_45c89d1f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-45c89d1f"
        date = "2026-12-04"
        campaign = "tlsh-45c89d1f"
        family = ""
        hash = "143bd162b66f41791fa8fbbd9e45503638bfc571e4d201e722f0e0f421c12e5c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-45c89d1f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  restart) $0 stop; sleep 1; $0 start ;;" ascii
        $s1 = "# Required-Start:    $network" ascii
        $s2 = "### BEGIN INIT INFO" ascii
        $s3 = "### END INIT INFO" ascii
    condition:
        filesize < 1048576 and 4 of them
}
