rule Sightlines_tlsh_b25f4d99_remcos
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b25f4d99"
        date = "2026-12-04"
        campaign = "tlsh-b25f4d99"
        family = "remcos"
        hash = "037e9dabd8867016ca4e2f9149698d2f18aba53e91e9a7ccdc7ffe97aa8d8f79"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b25f4d99.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "30\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u" ascii
        $s1 = "32\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u0030\\u" ascii
        $s2 = "030\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\" ascii
        $s3 = "032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u0030\\" ascii
        $s4 = "u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u003" ascii
        $s5 = "0\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u0" ascii
        $s6 = "2\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u0030\\u0" ascii
        $s7 = "0030\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075" ascii
        $s8 = "32\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u" ascii
        $s9 = "5c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u" ascii
        $s10 = "032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\" ascii
        $s11 = "u0030\\u0032\\u0032\\u005c\\u0075\\u0030\\u0030\\u0032\\u0062\\u005c\\u0075\\u0030\\u0030\\u0032\\u0032\\u005c\\u007" ascii
    condition:
        filesize < 1612576 and 12 of them
}
