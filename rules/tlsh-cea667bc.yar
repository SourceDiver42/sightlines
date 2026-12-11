rule Sightlines_tlsh_cea667bc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-cea667bc"
        date = "2026-12-09"
        campaign = "tlsh-cea667bc"
        family = ""
        hash = "60b429f8d1704bf6599cee1f930dd80976f468a74a98141eac7b20b965853a6c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-cea667bc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (Ubuntu 10.3.0-1ubuntu1) 10.3.0" ascii
        $s1 = "/mnt/mtdblock/zk_bridge.cfg" ascii
        $s2 = "VPS_IP=\"168.138.147.21\"" ascii
        $s3 = ".note.gnu.build-id" ascii
        $s4 = "ZK_PORT=\"4370\"" ascii
        $s5 = ".gnu.attributes" ascii
        $s6 = ".MIPS.abiflags" ascii
        $s7 = "$168.138.147.21" ascii
        $s8 = "VPS_PORT=" ascii
        $s9 = ".reginfo" ascii
        $s10 = ".comment" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
