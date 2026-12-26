rule Sightlines_tlsh_f23cea4d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f23cea4d"
        date = "2026-12-20"
        campaign = "tlsh-f23cea4d"
        family = ""
        hash = "31f55cdf0b1a7e776ff19854051b3740da7d84345c0bedc7dc1f4f0f6403b100"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f23cea4d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "cd /tmp 2>/dev/null || cd /var/run 2>/dev/null || cd /dev/shm 2>/dev/null || exit 0" ascii
        $s1 = "M=$(uname -m 2>/dev/null)" ascii
        $s2 = "  aarch64|arm64) A=aarch64 ;;" ascii
        $s3 = "l 2>/dev/null" ascii
    condition:
        filesize < 1048576 and 4 of them
}
