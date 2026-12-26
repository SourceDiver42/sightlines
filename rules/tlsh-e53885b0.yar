rule Sightlines_tlsh_e53885b0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e53885b0"
        date = "2026-12-09"
        campaign = "tlsh-e53885b0"
        family = ""
        hash = "0b54f0cfddb27b284c925589c4f84a9de90dc0eddef5d6a17b54f1e717bccbc3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e53885b0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "- U-su (A): Jeonghwakdo >= 92%, Meomchum < 15 bun" ascii
        $s1 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s2 = "- Teuk-geup (S): Jeonghwakdo >= 97%, Meomchum < 5 bun" ascii
        $s3 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s4 = "The value for column 'jacfsnhsdfhjdak' in table 'DataTable11' is DBNull." wide
        $s5 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s6 = "The value for column 'jacfsnhsdfhjdak' in table 'DataTable1' is DBNull." wide
        $s7 = "The value for column 'ujwhsfgwe' in table 'DataTable11' is DBNull." wide
        $s8 = "Eodun Won: Cheongong (Hole: Hook Lifts)  |  Balkeun Won: Mak-eum (Solid: Needle Pushed)" wide
        $s9 = "The value for column 'faafsfwqegftrewg' in table 'DataTable11' is DBNull." wide
        $s10 = "The value for column 'ujwhsfgwe' in table 'DataTable1' is DBNull." wide
        $s11 = "Jikjo Un-yong Bogoseo (Jacquard Loom Operation Report)" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1880064 and 12 of them
}
