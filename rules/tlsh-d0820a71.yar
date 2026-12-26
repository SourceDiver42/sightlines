rule Sightlines_tlsh_d0820a71_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-d0820a71"
        date = "2026-12-07"
        campaign = "tlsh-d0820a71"
        family = ""
        hash = "44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-d0820a71.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "x6Ex4Bx25x6Cx66x7Cx67x5Bx27x18x46x7Bx26x63x60x1Dx40x08xD1x63x63x19x43x63x62x3Cx63x19x26x29x42 x28x43" ascii
        $s1 = "x00xE6x2Fx22x4Fx07xD0xF4x7FxF3x6Ex42x2Ex51x1Ex66xE4x62x1Ex03xE5x0Bx40xE3x66x0Cx7E xE3x6Fx26x4FxF6x6E" ascii
        $s2 = "x19x46x19x42x3Bx20x6Bx22x2Bx20xE3x6FxF6x6Ex0Bx00x09x00x09x00x00x00xFFx00x04xD1x43x65xE6x2F x01xE4xF3" ascii
        $s3 = "x09x00x30x03x40x00x53x61x63x67x13x66x04xD1xE6x2Fx43x65xF3x6Ex05xE4xE3x6FxF6x6Ex2Bx41 x09x00x30x03x40" ascii
        $s4 = "x0Bx00x09x00x30x03x40x00x53x61x63x67x13x66x04xD1xE6x2Fx43x65xF3x6Ex04xE4xE3x6F xF6x6Ex2Bx41x09x00x30" ascii
        $s5 = "x6ExE3x6FxF6x6Ex2Bx41x09x00x09x00x30x03x40x00x04xD1x43x65xE6x2Fx06xE4xF3x6ExE3x6FxF6x6E x2Bx41x09x00" ascii
        $s6 = "x00x00x00x00x00x00x00x00x00x00x00x00x00x00x06x00x00x00x04x00x00x00x5Cx65x18xE1x28x45xE6x2Fx1Dx44 xF3" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 7 of them
}
