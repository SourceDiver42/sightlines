rule Sightlines_imphash_0c05b578_salatstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-0c05b578"
        date = "2026-11-29"
        campaign = "imphash-0c05b578"
        family = "salatstealer"
        hash = "9911df884ef3686ff1a9e6e6df8cee89078283ead7d1d514023c6a7aa3118eef"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-0c05b578.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "@SUVWATAUAVAWeH" ascii
        $s1 = "D$ H3L$ H3" ascii
        $s2 = "L$HH1D$ " ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5337240 and 3 of them
}
