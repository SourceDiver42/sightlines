rule Sightlines_host_67e976ec_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-67e976ec"
        date = "2026-12-11"
        campaign = "host-67e976ec"
        family = ""
        hash = "0776250c26bfe1e4fdd867a13c3b88adb451a95d21ab0b8f2c802e343d1775d0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-67e976ec.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "YftFRDRNHkNazVE737kDqW24FxiD2oPbsFj3amvBJFU2UHUc7QME3Paun -p $A \\" ascii
        $s1 = "    [ -f $X ] && $X --donate-level 1 -o 45.32.65.138:3333  -u 87ganx8p383fkVKWU9vuckX9bFHixueWbMWzVf" ascii
        $s2 = "# \"fg\" mode: run the miner loop in FOREGROUND (host-side adb keeper pattern " ascii
        $s3 = "# Beekeeper stage-1 (busybox-OR-toybox safe, pre-provisioned variant)." ascii
        $s4 = "# backgrounded children die when the adb session closes on toybox devices)" ascii
        $s5 = "# persistence: re-run stage1 every 30 min where cron exists" ascii
        $s6 = "# miner only if the deployer pushed a binary for our arch" ascii
        $s7 = "      --cpu-max-threads-hint=50 --no-color" ascii
        $s8 = "C2=http://93.115.172.195:18443" ascii
        $s9 = "  armv7l|armv8l|armv7) A=arm7 ;;" ascii
        $s10 = "OS=$(uname -s 2>/dev/null)" ascii
        $s11 = "    chmod 755 $X 2>/dev/null" ascii
    condition:
        filesize < 1048576 and 12 of them
}
