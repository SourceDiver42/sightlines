rule Sightlines_tlsh_fad7fd99_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fad7fd99"
        date = "2026-12-07"
        campaign = "tlsh-fad7fd99"
        family = ""
        hash = "6d7fa6eb3521b891eb0349593691362156a03a38ce8467140806ec1172a534bb"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fad7fd99.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "W='8BpVxQdnNv8Yv4Q6eAXE4WEDkhSJpYhKDZjrVgRX3WkuZ9HSRcBNHL115rvKdocHhBeAUS9ZnejGac9oq9EonCuy25gsr2k'" ascii
        $s1 = "  if command -v busybox >/dev/null 2>&1; then busybox wget -qO \"$2\" \"$1\" 2>/dev/null && return 0; fi" ascii
        $s2 = "  if command -v busybox >/dev/null 2>&1; then busybox wget -qO /dev/null \"$u\" 2>/dev/null && return " ascii
        $s3 = "-tag $T --foreground --instance-port 0 >/dev/null 2>&1 & # mirai-rs-agent\" >> /etc/rc.local 2>/dev/n" ascii
        $s4 = "    MARK=\"-c .mxcfg $ALGO $THREADS --huge-pages\"" ascii
        $s5 = "  if command -v wget >/dev/null 2>&1; then wget -qO /dev/null \"$u\" 2>/dev/null && return 0; fi" ascii
        $s6 = "    # Below 512 MB the RandomX light cache (256 MB) does not fit; cn/gpu only" ascii
        $s7 = "command -v nice >/dev/null 2>&1 && NOW=\"nice -n 19\"" ascii
        $s8 = "/null 2>&1 & # mirai-rs-miner\" >> /etc/rc.local 2>/dev/null" ascii
        $s9 = "  if command -v curl >/dev/null 2>&1; then curl -s -o /dev/null \"$u\" 2>/dev/null && return 0; fi" ascii
        $s10 = "      ALGO=\"-a cn/gpu --randomx-mode light\"" ascii
        $s11 = "  if command -v setsid >/dev/null 2>&1; then S=setsid; else S=; fi" ascii
    condition:
        filesize < 1048576 and 12 of them
}
