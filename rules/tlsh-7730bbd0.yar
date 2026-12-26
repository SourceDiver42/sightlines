rule Sightlines_tlsh_7730bbd0_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7730bbd0"
        date = "2026-12-11"
        campaign = "tlsh-7730bbd0"
        family = "mirai"
        hash = "0866f7b0c7ec400279e908add084bab581faf3dd831a468430dcfc03b23e9399"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7730bbd0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "__vdso_clock_gettime64" ascii
        $s1 = ".gnu.attributes" ascii
        $s2 = ".MIPS.abiflags" ascii
        $s3 = ".rel.dyn" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 4 of them
}
