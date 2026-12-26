rule Sightlines_tlsh_52431904_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-52431904"
        date = "2026-12-04"
        campaign = "tlsh-52431904"
        family = ""
        hash = "4377208c4f796ffc003ad8fdf2a0fd01c4a163de8ccd8e7034290f215f73f68b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-52431904.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "RepositoryUrl'https://github.com/AvaloniaUI/Avalonia/" ascii
        $s1 = "jAvaloniaUI.Xpf.WpfAbstractions, PublicKey=002400000480000094000000060200000024000052534131000400000" ascii
        $s2 = "0e7027f67871e773a8fde8938c81dd402ba65b9201d60593e96c492651e889cc13f1415ebb53fac1131ae0bd333c5ee60216" ascii
        $s3 = "72d9718ea31a8aebd0da0072f25d87dba6fc90ffd598ed4da35e44c398c454307e8e33b8426143daec9f596836f97c8f7475" ascii
        $s4 = "0100c1bba1142285fe0419326fb25866ba62c47e6c2b5c1ab0c95b46413fad375471232cb81706932e1cef38781b9ebd39d5" ascii
        $s5 = "c1bba1142285fe0419326fb25866ba62c47e6c2b5c1ab0c95b46413fad375471232cb81706932e1cef38781b9ebd39d51004" ascii
        $s6 = "ea31a8aebd0da0072f25d87dba6fc90ffd598ed4da35e44c398c454307e8e33b8426143daec9f596836f97c8f74750e5975c" ascii
        $s7 = "67871e773a8fde8938c81dd402ba65b9201d60593e96c492651e889cc13f1415ebb53fac1131ae0bd333c5ee6021672d9718" ascii
        $s8 = "d0b5cd7d6c41e574a8bc66b64836b7c7e707e1aa393d27e33a08f372c1c9965be81658937c85698f4a1c0f73be68a61ffce0" ascii
        $s9 = "d74992dc94ecafae031019197ff4263d87ac0a5835fab101c973ccab6fa6e7d90e8f987374f7c6de18dd0b5cd7d6c41e574a" ascii
        $s10 = "0e5975c64e2189f45def46b2a2b1247adc3652bf5c308055da9" ascii
        $s11 = "00a7f4b8b7db0bfb8d74992dc94ecafae031019197ff4263d87ac0a5835fab101c973ccab6fa6e7d90e8f987374f7c6de18d" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
