rule Sightlines_host_f22d71ce_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-f22d71ce"
        date = "2026-12-23"
        campaign = "host-f22d71ce"
        family = ""
        hash = "1334fcf7fad5bd46482039ab5a15608d2078b5e5c5e255c2fe226c2a52068393"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-f22d71ce.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/mnt/mtdblock/zk_bridge.cfg" ascii
        $s1 = "VPS_IP=\"168.138.147.21\"" ascii
        $s2 = ".note.gnu.build-id" ascii
        $s3 = "ZK_PORT=\"4370\"" ascii
        $s4 = "VPS_PORT=" ascii
        $s5 = ".comment" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 6 of them
}
