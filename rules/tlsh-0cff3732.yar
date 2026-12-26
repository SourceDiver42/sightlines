rule Sightlines_tlsh_0cff3732_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0cff3732"
        date = "2026-12-11"
        campaign = "tlsh-0cff3732"
        family = "mirai"
        hash = "2c7bbcf059eacceac7b5a21391ba174bf1dfeed3d1ede16e320dff585adafa05"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0cff3732.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".gnu.attributes" ascii
        $s1 = ".MIPS.abiflags" ascii
        $s2 = ".rel.dyn" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 3 of them
}
