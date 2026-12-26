rule Sightlines_host_1ac042d6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-1ac042d6"
        date = "2026-12-24"
        campaign = "host-1ac042d6"
        family = ""
        hash = "1cdfe2c5bb62b61c50c12b8508d293620b58f3ddbfbe7fd89b60d2ab65854772"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-1ac042d6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "rm -f \"$N\" /tmp/.dlog /tmp/.p2s-* /tmp/sess_0 /tmp/sess_attacksessionid0001 /var/lib/php/sessions/se" ascii
        $s1 = "# memory-only default: the bot keeps running after its file is unlinked" ascii
        $s2 = "cd /tmp 2>/dev/null || cd /var/run 2>/dev/null || cd /dev/shm 2>/dev/null || exit 0" ascii
        $s3 = "  for L in /var/log/apache2/access.log /var/log/apache2/error.log /var/log/nginx/access.log /var/log" ascii
        $s4 = "  armv5*|armel|armv5tejl) A=armv5l ;;" ascii
        $s5 = "M=$(uname -m 2>/dev/null)" ascii
        $s6 = "  aarch64|arm64) A=aarch64 ;;" ascii
        $s7 = "history -c 2>/dev/null" ascii
        $s8 = "B=\"http://64.89.162.52\"" ascii
        $s9 = "/nginx/error.log; do" ascii
        $s10 = "ss_0 2>/dev/null" ascii
        $s11 = "unset HISTFILE" ascii
    condition:
        filesize < 1048576 and 12 of them
}
