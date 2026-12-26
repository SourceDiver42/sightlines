rule Sightlines_mutex_17b466d2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign mutex-17b466d2"
        date = "2026-12-04"
        campaign = "mutex-17b466d2"
        family = ""
        hash = "201dcc861676808b46a7f32656f32a97f8fa3338100b3aaa08c8e930fce29d8b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/mutex-17b466d2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/yxPj|\\jjb" ascii
        $s1 = "W]Z!LC)z" ascii
        $s2 = "`wx3PEe[" ascii
        $s3 = "e~XO]KCk" ascii
        $s4 = "5NNK#6?^" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1388618 and 4 of them
}
