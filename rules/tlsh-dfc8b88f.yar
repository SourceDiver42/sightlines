rule Sightlines_tlsh_dfc8b88f_mettle
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-dfc8b88f"
        date = "2026-12-10"
        campaign = "tlsh-dfc8b88f"
        family = "mettle"
        hash = "7281ba80ab8d9381405e327ea50e24d9cf2457760a455fa128b9a1b332e3926b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-dfc8b88f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "curl -O http://196.251.102.210/8844" ascii
        $s1 = "chmod 777 v.sh" ascii
        $s2 = "chmod 777 8844" ascii
        $s3 = "#!/bin/bash" ascii
    condition:
        filesize < 1048576 and 4 of them
}
